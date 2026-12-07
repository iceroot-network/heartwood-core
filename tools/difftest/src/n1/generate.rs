//! Scenarios drawn from a seed: valid ones only (every intent is accepted by the releases that have
//! its operation), shaped so that the comparison can read them (plan 6.5, "What the scenarios keep
//! to").
//!
//! A drawn scenario has three rounds on the formats-only prefix. Twelve accounts vote in round 1,
//! each for 20 validators at 5 %, after the big wallet has paid them different amounts, so that
//! every validator has a weight of its own and rounds 2 and 3 have no tie. The rest are transfers,
//! burns, key rotations and validator key updates, and now and then a name registration (this
//! release only, S-ID-08). A validator registration is not drawn: the previous release takes it
//! only behind the full ladder (block scheme), so it belongs to the ladder scenarios of
//! `scenarios/id`. Fees are the defaults of the kinds: whole multiples of 10 base units above both
//! floors.

use serde_json::{Value, json};

use super::Res;
use super::mapping::BURN_MINIMUM;
use super::rng::Rng;
use super::scenario::{FORMAT, Scenario};

/// Voters in a drawn scenario.
pub const VOTERS: usize = 12;

fn voter_roles() -> Vec<String> {
    (1..=VOTERS).map(|i| format!("a{i}")).collect()
}

/// The validators each voter votes for (20 positions each), such that every position of 1 to 53 is
/// named by at least one voter.
fn ballots(rng: &mut Rng) -> Vec<Vec<u32>> {
    loop {
        let mut sets: Vec<Vec<u32>> = (0..VOTERS)
            .map(|_| {
                rng.distinct(53, 20)
                    .into_iter()
                    .map(|p| p as u32 + 1)
                    .collect()
            })
            .collect();
        let mut covered = [false; 54];
        for set in &sets {
            for p in set {
                covered[*p as usize] = true;
            }
        }
        let missing: Vec<u32> = (1..=53).filter(|p| !covered[*p as usize]).collect();
        // Put each missing position into a voter, replacing one that others also name.
        let mut count = [0u32; 54];
        for set in &sets {
            for p in set {
                count[*p as usize] += 1;
            }
        }
        let mut ok = true;
        for m in missing {
            let voter = rng.below(VOTERS as u64) as usize;
            let Some(slot) = sets[voter].iter().position(|p| count[*p as usize] > 1) else {
                ok = false;
                break;
            };
            count[sets[voter][slot] as usize] -= 1;
            sets[voter][slot] = m;
            count[m as usize] += 1;
        }
        // Two validators named by the very same voters would have the same weight whatever the
        // balances: draw again until every validator has a set of voters of its own.
        let mut masks: Vec<u16> = (1..=53u32)
            .map(|p| {
                sets.iter()
                    .enumerate()
                    .filter(|(_, set)| set.contains(&p))
                    .fold(0u16, |mask, (voter, _)| mask | (1 << voter))
            })
            .collect();
        masks.sort_unstable();
        masks.dedup();
        if ok && masks.len() == 53 {
            for set in &mut sets {
                set.sort_unstable();
            }
            return sets;
        }
    }
}

/// Draw the scenario of `seed`.
pub fn scenario(seed: &str) -> Res<Scenario> {
    let mut rng = Rng::new(seed);
    let mut accounts = voter_roles();
    accounts.push("b1".into());
    accounts.push("b2".into());
    let ballots = ballots(&mut rng);
    let mut intents: Vec<Value> = Vec::new();
    // Height 3: the big wallet pays each voter an amount of its own.
    let pay: Vec<Value> = voter_roles()
        .iter()
        .map(|r| json!([r, (rng.between(1, 5_000) * 1_000_000_000).to_string()]))
        .collect();
    intents.push(json!({"at": 3, "kind": "transfer", "sender": "funder", "to": pay}));
    // Heights 4 to 9: the votes, two a block.
    for (i, set) in ballots.iter().enumerate() {
        let votes: Vec<Value> = set.iter().map(|p| json!([format!("v{p}"), 5])).collect();
        intents.push(json!({"at": 4 + (i / 2) as u32, "kind": "vote", "sender": voter_roles()[i], "votes": votes}));
    }
    // The rest, at heights of their own from 12 to 150.
    let mut heights: Vec<u32> = (0..8).map(|_| rng.between(12, 150) as u32).collect();
    heights.sort_unstable();
    let mut named = false;
    for at in heights {
        let a = voter_roles()[rng.below(VOTERS as u64) as usize].clone();
        let b = ["b1", "b2"][rng.below(2) as usize].to_owned();
        let intent = match rng.below(7) {
            0 | 1 => {
                json!({"at": at, "kind": "transfer", "sender": a, "to": [[b, (rng.between(1, 900) * 1_000_000).to_string()]]})
            }
            2 => {
                // A burn below the minimum is refused by both releases (BU-1), so a drawn burn is
                // never smaller than it. The draw is the same as before and only a draw under the
                // minimum is raised to it: every other value of every seed stays as it was.
                let amount = (u128::from(rng.between(1, 90)) * 1_000_000).max(BURN_MINIMUM);
                json!({"at": at, "kind": "burn", "sender": a, "amount": amount.to_string()})
            }
            3 => json!({"at": at, "kind": "rotate", "sender": a}),
            4 => json!({"at": at, "kind": "update", "sender": format!("v{}", rng.between(1, 53)),
                "role": if rng.below(2) == 0 { "consensus" } else { "node" }}),
            5 if !named => {
                named = true;
                json!({"at": at, "kind": "name_register", "sender": "b2", "name": "alice", "sanctioned": "S-ID-08"})
            }
            _ => {
                json!({"at": at, "kind": "transfer", "sender": b, "to": [[a, (rng.between(1, 90) * 1_000_000).to_string()]]})
            }
        };
        intents.push(intent);
    }
    intents.sort_by_key(|i| i["at"].as_u64().unwrap_or(0));
    // One validator updates at most one key of a role in a round (a pending key blocks another):
    // keep the first update of each validator and role, drop the rest.
    let mut seen = std::collections::BTreeSet::new();
    intents.retain(|i| {
        if i["kind"] == "update" {
            seen.insert((i["sender"].to_string(), i["role"].to_string()))
        } else {
            true
        }
    });
    let value = json!({
        "format": FORMAT, "name": format!("drawn-{seed}"), "seed": format!("d{seed}"), "rounds": 3, "tier": "rounds",
        "accounts": accounts, "intents": intents,
    });
    Scenario::from_value(&value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::n1::scenario::{Kind, Verdict};

    #[test]
    fn a_seed_draws_one_scenario_and_it_is_valid() {
        let a = scenario("t1").unwrap();
        let b = scenario("t1").unwrap();
        let c = scenario("t2").unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.rounds, 3);
        assert!(
            a.intents
                .iter()
                .all(|i| i.pq != Verdict::Refused(String::new()))
        );
    }

    fn burns(seed: &str) -> Vec<u128> {
        scenario(seed)
            .unwrap()
            .intents
            .iter()
            .filter_map(|i| match &i.kind {
                Kind::Burn { amount } => Some(*amount),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn a_drawn_burn_is_never_below_the_minimum_both_releases_enforce() {
        // The batch of seed 301 drew its 300 scenarios from these tags (batch.rs).
        let mut tags = vec!["301".to_owned()];
        tags.extend((2..=300).map(|n| format!("301-{n}")));
        let mut seen = 0;
        for tag in &tags {
            for amount in burns(tag) {
                seen += 1;
                assert!(amount >= BURN_MINIMUM, "{tag}: burn of {amount}");
            }
        }
        assert!(seen > 100, "the seeds draw burns ({seen})");
    }

    #[test]
    fn the_two_scenarios_that_drew_the_smallest_burn_now_burn_the_minimum() {
        // Index 54 and 208 of seed 301 drew 1,000,000 (0.01), which both releases refuse; only
        // that draw changed, the 64,000,000 burn beside it in 208 is as it was.
        assert_eq!(burns("301-54"), vec![BURN_MINIMUM]);
        assert_eq!(burns("301-208"), vec![64_000_000, BURN_MINIMUM]);
    }

    #[test]
    fn a_burn_below_the_minimum_is_still_a_refusal_a_file_can_state() {
        // A scenario file may carry a burn under the minimum, with the refusal each side gives, so
        // the comparison still reports it; the generator only stops drawing one by accident.
        assert_eq!(BURN_MINIMUM * crate::n1::mapping::K, 20_000_000_000_000_000);
        let mut value = scenario("301-54").unwrap().to_value();
        for intent in value["intents"].as_array_mut().unwrap() {
            if intent["kind"] == "burn" {
                intent["amount"] = json!((BURN_MINIMUM / 2).to_string());
                intent["pq"] = json!("refused:ERR_APPLY");
                intent["id"] = json!("refused:burn_below_minimum");
            }
        }
        let s = Scenario::from_value(&value).unwrap();
        let burn = s
            .intents
            .iter()
            .find(|i| matches!(i.kind, Kind::Burn { .. }))
            .unwrap();
        assert_eq!(burn.pq, Verdict::Refused("ERR_APPLY".into()));
        assert_eq!(burn.id, Verdict::Refused("burn_below_minimum".into()));
        assert!(matches!(burn.kind, Kind::Burn { amount } if amount == BURN_MINIMUM / 2));
    }

    #[test]
    fn every_drawn_scenario_votes_for_all_fifty_three_validators_from_twelve_accounts() {
        for seed in ["a", "b", "c", "d", "e", "f"] {
            let s = scenario(seed).unwrap();
            let mut named = std::collections::BTreeSet::new();
            let mut voters = 0;
            for intent in &s.intents {
                if let Kind::Vote { votes } = &intent.kind {
                    voters += 1;
                    assert_eq!(votes.len(), 20);
                    assert!(votes.iter().all(|(_, percent)| *percent == 5));
                    named.extend(votes.iter().map(|(r, _)| r.clone()));
                }
            }
            assert_eq!(voters, VOTERS, "{seed}");
            assert_eq!(named.len(), 53, "{seed}");
        }
    }

    #[test]
    fn no_two_validators_are_named_by_the_same_voters() {
        for seed in ["a", "b", "c", "d", "e", "f", "g", "h"] {
            let s = scenario(seed).unwrap();
            let mut sets = std::collections::BTreeSet::new();
            for p in 1..=53 {
                let role = format!("v{p}");
                let voters: Vec<&str> = s
                    .intents
                    .iter()
                    .filter_map(|i| match &i.kind {
                        Kind::Vote { votes } if votes.iter().any(|(r, _)| *r == role) => {
                            Some(i.sender.as_str())
                        }
                        _ => None,
                    })
                    .collect();
                assert!(sets.insert(voters), "{seed}: {role} shares its voters");
            }
        }
    }

    #[test]
    fn a_validator_updates_a_role_once_and_the_scenario_round_trips() {
        for seed in ["x", "y", "z"] {
            let s = scenario(seed).unwrap();
            let mut seen = std::collections::BTreeSet::new();
            for i in &s.intents {
                if let Kind::Update { role } = &i.kind {
                    assert!(
                        seen.insert((i.sender.clone(), *role as u8 as u32)),
                        "{seed}"
                    );
                }
            }
            assert_eq!(Scenario::from_value(&s.to_value()).unwrap(), s);
        }
    }
}
