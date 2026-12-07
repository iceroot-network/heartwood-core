//! The vote weights of a snapshot against the reference model (`votes.md`, sections 2 to 4), on
//! accounts drawn around the 5 percent threshold: a balance equal to it, one unit either side, a
//! multiple of it, validator accounts in each status that hold a vote.
//!
//! The model is asked for the weights of a state given in full (`vote_weights` of the oracle). The
//! code under test is the three computations that read a ledger built with the public calls:
//! `take_snapshot` (what the ranking reads), the pure function of the accounts alone, and the
//! incremental weights with the exclusions taken out. All three must equal the model's.

use std::collections::BTreeMap;

use heartwood_primitives::{Address, Amount, AnyPublicKey, AssetId, Name, SchemeId};
use heartwood_state::Ledger;
use heartwood_state::accounts::vote_weights::vote_weights_at_snapshot;
use heartwood_state::accounts::{VoteEntry, VoteWeightRules};
use heartwood_state::dpos::take_snapshot;
use heartwood_state::validators::{KeyRecord, ValidatorKeys, ValidatorRecord, ValidatorStatus};
use proptest::prelude::*;
use serde_json::{Value, json};

use crate::id_model::{Oracle, Row, draw, runner};

/// The 5 percent rule, in basis points.
const BASIS_POINTS: u16 = 500;

/// A vote: validator positions with basis points.
type Votes = Vec<(usize, u16)>;

/// One drawn state.
#[derive(Debug, Clone)]
struct WeightCase {
    /// The status of each validator: 0 active, 1 resigned temporarily, 2 resigned permanently.
    statuses: Vec<u8>,
    supply: u128,
    burned: u128,
    /// The holder byte, the ROOT balance and the vote (validator position, basis points).
    accounts: Vec<(u8, u128, Option<Votes>)>,
}

impl WeightCase {
    fn threshold(&self) -> u128 {
        self.supply / 10_000 * u128::from(BASIS_POINTS)
            + self.supply % 10_000 * u128::from(BASIS_POINTS) / 10_000
    }

    fn args(&self) -> Value {
        let accounts: Vec<Value> = self
            .accounts
            .iter()
            .map(|(byte, balance, vote)| json!([byte, balance.to_string(), vote]))
            .collect();
        json!({
            "statuses": self.statuses,
            "supply": self.supply.to_string(),
            "burned": self.burned.to_string(),
            "accounts": accounts,
        })
    }

    /// How the case meets the threshold, to show that the boundary is drawn.
    fn class(&self) -> &'static str {
        let threshold = self.threshold();
        let voters = self.accounts.iter().filter(|(_, _, vote)| vote.is_some());
        let mut near = false;
        for (_, balance, _) in voters {
            if *balance == threshold && threshold > 0 {
                return "a voter equal to the threshold";
            }
            near |= balance.abs_diff(threshold) == 1;
        }
        if near {
            "a voter one unit from the threshold"
        } else {
            "no voter at the threshold"
        }
    }
}

fn name_of(position: usize) -> Vec<u8> {
    let position = u8::try_from(position).unwrap_or(0);
    vec![97 + position / 26, 97 + position % 26]
}

/// An even split of 10,000 basis points over `count` validators starting at `first` (wrapping), the
/// leftover to the first entries.
fn vote_of(first: usize, count: usize, validators: usize) -> Votes {
    let count = count.clamp(1, validators);
    let each = 10_000 / count;
    let extra = 10_000 % count;
    let mut picks: Vec<usize> = (0..count)
        .map(|i| first.saturating_add(i) % validators)
        .collect();
    picks.sort_unstable();
    picks
        .into_iter()
        .enumerate()
        .map(|(i, position)| {
            let points = each + usize::from(i < extra);
            (position, u16::try_from(points).unwrap_or(u16::MAX))
        })
        .collect()
}

fn cases() -> impl Strategy<Value = WeightCase> {
    (3usize..=9).prop_flat_map(|validators| {
        (
            proptest::collection::vec(
                prop_oneof![6 => Just(0u8), 2 => Just(1u8), 2 => Just(2u8)],
                validators..=validators,
            ),
            prop_oneof![
                3 => Just(10u128.pow(26)),
                2 => 10u128.pow(5)..10u128.pow(12),
                2 => 10u128.pow(20)..10u128.pow(27),
                1 => 1u128..200,
            ],
            0u128..=1_000,
            proptest::collection::vec((0u8..8, 0u8..9, 0usize..64, 1usize..=9, 0u8..5), 0..=6),
        )
            .prop_map(move |(statuses, supply, burn_mille, specs)| {
                let mut case = WeightCase {
                    statuses,
                    supply,
                    burned: supply / 4 / 1_000 * burn_mille,
                    accounts: Vec::new(),
                };
                let threshold = case.threshold();
                for (index, (who, kind, first, count, with_vote)) in specs.into_iter().enumerate() {
                    // A validator's own account in one draw of eight, otherwise an ordinary one.
                    let byte = if who == 0 {
                        u8::try_from(first % validators + 1).unwrap_or(1)
                    } else {
                        100 + u8::try_from(index).unwrap_or(0)
                    };
                    if case.accounts.iter().any(|(b, _, _)| *b == byte) {
                        continue;
                    }
                    let balance = match kind {
                        0 => 0,
                        1 => u128::try_from(first).unwrap_or(0) + 1,
                        2 => threshold.saturating_sub(1),
                        3 | 4 => threshold,
                        5 => threshold.saturating_add(1),
                        6 => threshold.saturating_mul(2),
                        7 => threshold / 2,
                        _ => threshold.saturating_mul(3),
                    };
                    let vote = (with_vote != 0).then(|| vote_of(first, count, validators));
                    case.accounts.push((byte, balance, vote));
                }
                case
            })
    })
}

fn key(byte: u8) -> Result<KeyRecord, String> {
    let mut bytes = vec![byte; 1952];
    if let Some(slot) = bytes.get_mut(40) {
        *slot = 1;
    }
    Ok(KeyRecord {
        key: AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes)
            .map_err(|e| format!("a public key: {e}"))?,
        since: 1,
    })
}

/// The three computations of this release on the ledger of `case`, as `name:weight,...`.
fn weights_here(case: &WeightCase) -> Result<String, String> {
    let fail = |what: &'static str| move |e: heartwood_state::StateError| format!("{what}: {e}");
    let mut ledger = Ledger::new();
    for (index, status) in case.statuses.iter().enumerate() {
        let byte = u8::try_from(index + 1).unwrap_or(1);
        let account = Address::from_bytes([byte; 32]);
        let status = match status {
            0 => ValidatorStatus::Active,
            1 => ValidatorStatus::ResignedTemporarily,
            _ => ValidatorStatus::ResignedPermanently,
        };
        ledger
            .insert_validator(ValidatorRecord {
                account,
                name: Name::from_bytes(&name_of(index)).map_err(|e| format!("a name: {e}"))?,
                keys: ValidatorKeys {
                    consensus: key(byte)?,
                    node: key(byte.wrapping_add(50))?,
                    pending_consensus: None,
                },
                status,
                resigned: 0,
                terms: None,
                registered: 1,
                production: Default::default(),
            })
            .map_err(fail("a validator"))?;
        ledger
            .modify_account(account, |a| {
                a.mark_validator();
                Ok(())
            })
            .map_err(fail("a validator account"))?;
    }
    let issued = case
        .supply
        .checked_add(case.burned)
        .ok_or("the supply overflows")?;
    ledger
        .record_issued(AssetId::ROOT, Amount::new(issued))
        .map_err(fail("issued"))?;
    ledger
        .record_burned(AssetId::ROOT, Amount::new(case.burned))
        .map_err(fail("burned"))?;
    for (byte, balance, vote) in &case.accounts {
        let address = Address::from_bytes([*byte; 32]);
        if *balance > 0 {
            ledger
                .credit(address, AssetId::ROOT, Amount::new(*balance))
                .map_err(fail("a credit"))?;
        }
        let entries = vote
            .as_ref()
            .map(|picks| {
                picks
                    .iter()
                    .map(|(position, points)| {
                        Ok(VoteEntry {
                            validator: Name::from_bytes(&name_of(*position))
                                .map_err(|e| format!("a name: {e}"))?,
                            basis_points: *points,
                        })
                    })
                    .collect::<Result<Vec<_>, String>>()
            })
            .transpose()?;
        if entries.is_some() {
            ledger
                .modify_account(address, |a| {
                    a.set_vote(entries);
                    Ok(())
                })
                .map_err(fail("a vote"))?;
        }
    }
    let rules = VoteWeightRules {
        supply_threshold_basis_points: BASIS_POINTS,
    };
    let text = |weights: &BTreeMap<Name, Amount>| {
        weights
            .iter()
            .map(|(name, weight)| format!("{}:{weight}", name.as_str()))
            .collect::<Vec<_>>()
            .join(",")
    };
    let snapshot = take_snapshot(&ledger, &rules).map_err(fail("the snapshot"))?;
    let pure = vote_weights_at_snapshot(&ledger, &rules).map_err(fail("the pure function"))?;
    let incremental = ledger
        .vote_weights()
        .at_snapshot(&ledger, &rules)
        .map_err(fail("the incremental weights"))?;
    let (a, b, c) = (text(&snapshot.weights), text(&pure), text(&incremental));
    if a == b && b == c {
        Ok(a)
    } else {
        Ok(format!(
            "the paths differ: snapshot {a} | pure {b} | incremental {c}"
        ))
    }
}

/// The oracle's weights as `name:weight,...`, in name order.
fn weights_of_model(answer: &Value) -> Result<String, String> {
    let object = answer["weights"]
        .as_object()
        .ok_or("the oracle gave no weights")?;
    let sorted: BTreeMap<&String, &str> = object
        .iter()
        .map(|(name, weight)| (name, weight.as_str().unwrap_or("?")))
        .collect();
    Ok(sorted
        .iter()
        .map(|(name, weight)| format!("{name}:{weight}"))
        .collect::<Vec<_>>()
        .join(","))
}

/// The property: the weights of a snapshot equal the model's.
pub(super) fn weight_property(
    oracle: &mut Oracle,
    cases_to_run: u64,
    seed: u64,
) -> Result<Row, String> {
    let mut row = Row::new("vote weights at a snapshot equal the model's, at the threshold");
    let mut runner = runner(seed, 6);
    let strategy = cases();
    for _ in 0..cases_to_run {
        let case: WeightCase = draw(&strategy, &mut runner)?;
        let expected = weights_of_model(&oracle.ask("vote_weights", case.args())?)?;
        let got = weights_here(&case)?;
        row.judge(&|| format!("case {case:?}"), case.class(), &expected, &got);
    }
    // A property that never draws a voter equal to the threshold cannot see a wrong comparison.
    if cases_to_run >= 300 {
        for class in [
            "a voter equal to the threshold",
            "a voter one unit from the threshold",
        ] {
            let seen = row.verdicts.get(class).copied().unwrap_or(0);
            if seen < cases_to_run / 20 {
                return Err(format!(
                    "the weight property drew {class} only {seen} times in {cases_to_run} cases"
                ));
            }
        }
    }
    Ok(row)
}
