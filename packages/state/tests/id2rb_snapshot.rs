//! The weights that rank the validators
//! at a round start against the specification's function of the accounts alone.
//!
//! `rank_validators` (the consensus path) reads `take_snapshot`; the 302-record corpus checks the
//! pure function `vote_weights_at_snapshot` and the incremental `VoteWeights::at_snapshot`. The two
//! must give one answer on every state the rules can reach, and the states here are those: the
//! validators are active or resigned, only a validator that resigned permanently holds a vote
//! (`votes.md`, section 1.2), and the voters sit above and below the threshold.

use std::collections::BTreeMap;

use heartwood_primitives::{Address, Amount, AnyPublicKey, AssetId, Name, SchemeId};
use heartwood_state::Ledger;
use heartwood_state::accounts::vote_weights::vote_weights_at_snapshot;
use heartwood_state::accounts::{VoteEntry, VoteWeightRules};
use heartwood_state::dpos::{rank_validators, take_snapshot};
use heartwood_state::validators::{KeyRecord, ValidatorKeys, ValidatorRecord, ValidatorStatus};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

const LABELS: [&str; 8] = ["a", "b", "c", "d", "e", "f", "g", "h"];

fn name(label: &str) -> Name {
    Name::from_bytes(label.as_bytes()).unwrap()
}

fn key(byte: u8) -> KeyRecord {
    let mut bytes = vec![byte; 1952];
    bytes[40] = 1;
    KeyRecord {
        key: AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).unwrap(),
        since: 1,
    }
}

fn validator_address(index: usize) -> Address {
    Address::from_bytes([200 + u8::try_from(index).unwrap(); 32])
}

fn validator_record(index: usize, status: ValidatorStatus) -> ValidatorRecord {
    let byte = 200 + u8::try_from(index).unwrap();
    ValidatorRecord {
        account: validator_address(index),
        name: name(LABELS[index]),
        keys: ValidatorKeys {
            consensus: key(byte),
            node: key(byte.wrapping_add(50)),
            pending_consensus: None,
        },
        status,
        resigned: 0,
        terms: None,
        registered: 1,
        production: Default::default(),
    }
}

fn random_vote(rng: &mut Rng) -> Vec<VoteEntry> {
    let count = 1 + usize::try_from(rng.below(LABELS.len() as u64)).unwrap();
    let mut left = 10_000u16;
    (0..count)
        .map(|i| {
            let share = if i + 1 == count {
                left
            } else {
                let most = left - u16::try_from(count - i - 1).unwrap();
                1 + u16::try_from(rng.below(u64::from(most))).unwrap()
            };
            left -= share;
            VoteEntry {
                validator: name(LABELS[i]),
                basis_points: share,
            }
        })
        .collect()
}

/// Fund `address` with `amount` ROOT as an issuance would, and give it `vote`.
fn fund_and_vote(ledger: &mut Ledger, address: Address, amount: u128, vote: Vec<VoteEntry>) {
    ledger
        .record_issued(AssetId::ROOT, Amount::new(amount))
        .unwrap();
    ledger
        .credit(address, AssetId::ROOT, Amount::new(amount))
        .unwrap();
    ledger
        .modify_account(address, |account| {
            account.set_vote(Some(vote));
            Ok(())
        })
        .unwrap();
}

fn weights_by_the_three_paths(
    ledger: &Ledger,
    rules: &VoteWeightRules,
) -> [BTreeMap<Name, Amount>; 3] {
    [
        take_snapshot(ledger, rules).unwrap().weights,
        vote_weights_at_snapshot(ledger, rules).unwrap(),
        ledger.vote_weights().at_snapshot(ledger, rules).unwrap(),
    ]
}

/// On every state the rules can reach, the three computations of the snapshot agree.
#[test]
fn the_three_snapshot_computations_agree_on_reachable_states() {
    let rules = VoteWeightRules {
        supply_threshold_basis_points: 500,
    };
    for case in 0..600u64 {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ (case + 1).wrapping_mul(0xD1B5_4A32_D192_ED03));
        let mut ledger = Ledger::new();
        for index in 0..LABELS.len() {
            // Active, resigned temporarily, resigned permanently.
            let status = match rng.below(4) {
                0 => ValidatorStatus::ResignedTemporarily,
                1 => ValidatorStatus::ResignedPermanently,
                _ => ValidatorStatus::Active,
            };
            ledger
                .insert_validator(validator_record(index, status))
                .unwrap();
            // A validator account exists (it carries the flag); only a permanently resigned one may
            // hold a vote.
            ledger
                .modify_account(validator_address(index), |account| {
                    account.mark_validator();
                    Ok(())
                })
                .unwrap();
            if status == ValidatorStatus::ResignedPermanently && rng.below(2) == 0 {
                let amount = u128::from(rng.below(1 << 40)) + 1;
                fund_and_vote(
                    &mut ledger,
                    validator_address(index),
                    amount,
                    random_vote(&mut rng),
                );
            }
        }
        // A few ordinary voters, some of them large enough to pass the threshold.
        let supply_target = 10u128.pow(24);
        for voter in 1..=8u8 {
            let amount = match rng.below(4) {
                0 => supply_target,
                1 => supply_target / 20 + u128::from(rng.below(3)),
                _ => u128::from(rng.below(1 << 40)) + 1,
            };
            fund_and_vote(
                &mut ledger,
                Address::from_bytes([voter; 32]),
                amount,
                random_vote(&mut rng),
            );
        }
        let [snapshot, pure, incremental] = weights_by_the_three_paths(&ledger, &rules);
        assert_eq!(
            snapshot, pure,
            "case {case}: take_snapshot against the pure function"
        );
        assert_eq!(
            incremental, pure,
            "case {case}: the incremental weights against the pure function"
        );
        rank_validators(&ledger, &rules).unwrap();
    }
}

/// A validator account that has not resigned permanently and holds a vote (a state the vote and
/// registration rules keep out of any chain) carries no weight: the snapshot takes its share out.
#[test]
fn a_validator_account_that_holds_a_vote_carries_no_weight_in_the_snapshot() {
    let rules = VoteWeightRules {
        supply_threshold_basis_points: 500,
    };
    let mut ledger = Ledger::new();
    for index in 0..LABELS.len() {
        ledger
            .insert_validator(validator_record(index, ValidatorStatus::Active))
            .unwrap();
        ledger
            .modify_account(validator_address(index), |account| {
                account.mark_validator();
                Ok(())
            })
            .unwrap();
    }
    let vote_for = |label: &str| {
        vec![VoteEntry {
            validator: name(label),
            basis_points: 10_000,
        }]
    };
    fund_and_vote(&mut ledger, validator_address(0), 1_000, vote_for("b"));
    fund_and_vote(
        &mut ledger,
        Address::from_bytes([1; 32]),
        500,
        vote_for("c"),
    );
    // A large holder without a vote keeps both voters below 5 % of the supply.
    ledger
        .record_issued(AssetId::ROOT, Amount::new(1_000_000))
        .unwrap();
    ledger
        .credit(
            Address::from_bytes([9; 32]),
            AssetId::ROOT,
            Amount::new(1_000_000),
        )
        .unwrap();
    let [snapshot, pure, incremental] = weights_by_the_three_paths(&ledger, &rules);
    assert_eq!(snapshot, pure);
    assert_eq!(incremental, pure);
    assert_eq!(pure.get(&name("b")), None);
    assert_eq!(pure.get(&name("c")), Some(&Amount::new(500)));
}
