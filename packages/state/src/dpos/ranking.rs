//! The ranking of the validators at a round's snapshot.
//!
//! Every registered validator that has not resigned (temporarily or permanently) is ranked by vote
//! weight, highest first; equal weights are ordered by the validator account's address, lowest
//! bytes first (the tie-break PQ switched to). The weights are those of the snapshot: an account
//! whose ROOT balance exceeds `floor(S × 500 / 10,000)`, `S = issued(ROOT) − burned(ROOT)`, carries
//! none for the round, and a validator account carries none at any time. The first
//! `activeValidators` are the seated validators.

use std::cmp::Reverse;
use std::collections::BTreeMap;

use heartwood_primitives::{Address, Amount, Name};

use super::snapshot::take_snapshot;
use crate::accounts::VoteWeightRules;
use crate::errors::StateError;
use crate::ledger::Ledger;
use crate::refusal::Refusal;
use crate::validators::{ValidatorRecord, ValidatorSet, ValidatorStatus};

/// A validator with its place in the ranking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RankedValidator {
    /// The validator's account.
    pub account: Address,
    /// The validator's name.
    pub name: Name,
    /// Its weight at the snapshot.
    pub weight: Amount,
}

/// The ranking of the validators that pass `keep` by the snapshot `weights` (keyed by validator
/// name): weight descending, then account address ascending. Rank 1 is first.
fn rank_where(
    validators: &ValidatorSet,
    weights: &BTreeMap<Name, Amount>,
    keep: impl Fn(&ValidatorRecord) -> bool,
) -> Vec<RankedValidator> {
    let mut ranked: Vec<RankedValidator> = validators
        .iter()
        .filter(|record| keep(record))
        .map(|record| RankedValidator {
            account: record.account,
            name: record.name.clone(),
            weight: weights.get(&record.name).copied().unwrap_or(Amount::ZERO),
        })
        .collect();
    ranked.sort_by_key(|entry| (Reverse(entry.weight), entry.account));
    ranked
}

/// The ranking of the unresigned `validators` by the snapshot `weights` (keyed by validator name):
/// weight descending, then account address ascending. Rank 1 is first.
pub fn rank_by_weight(
    validators: &ValidatorSet,
    weights: &BTreeMap<Name, Amount>,
) -> Vec<RankedValidator> {
    rank_where(validators, weights, |record| {
        record.status == ValidatorStatus::Active
    })
}

/// The ranking of every registered validator by the snapshot `weights`, the resigned included:
/// weight descending, then account address ascending, as [`rank_by_weight`] without its filter.
/// The election check of enforced finality reads it (`docs/finality.md` section 11), and the seated
/// rank of an enforced chain is this ranking restricted to the seated set.
pub fn rank_all_by_weight(
    validators: &ValidatorSet,
    weights: &BTreeMap<Name, Amount>,
) -> Vec<RankedValidator> {
    rank_where(validators, weights, |_| true)
}

/// [`rank_all_by_weight`] of the snapshot taken from `ledger` as it stands.
pub fn rank_all_validators(
    ledger: &Ledger,
    rules: &VoteWeightRules,
) -> Result<Vec<RankedValidator>, StateError> {
    let snapshot = take_snapshot(ledger, rules)?;
    Ok(rank_all_by_weight(ledger.validators(), &snapshot.weights))
}

/// The ranking of the snapshot taken from `ledger` as it stands: rank 1 first.
pub fn rank_validators(
    ledger: &Ledger,
    rules: &VoteWeightRules,
) -> Result<Vec<RankedValidator>, StateError> {
    let snapshot = take_snapshot(ledger, rules)?;
    Ok(rank_by_weight(ledger.validators(), &snapshot.weights))
}

/// The first `active_validators` of the ranking, in rank order. Fewer is `round_start_failed`
/// ([`StateError::Refused`]): a guard that block bytes cannot reach.
pub fn seat(ranked: &[RankedValidator], active_validators: u8) -> Result<Vec<Address>, StateError> {
    let seats = usize::from(active_validators);
    if seats == 0 || ranked.len() < seats {
        return Err(Refusal::RoundStartFailed.into());
    }
    Ok(ranked
        .iter()
        .take(seats)
        .map(|entry| entry.account)
        .collect())
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::type_complexity)]
mod tests {
    use super::*;
    use crate::validators::{KeyRecord, ValidatorKeys, ValidatorRecord};
    use heartwood_primitives::{AnyPublicKey, SchemeId};

    fn address(first: u8, second: u8) -> Address {
        let mut bytes = [0u8; 32];
        bytes[0] = first;
        bytes[1] = second;
        Address::from_bytes(bytes)
    }

    fn name(index: u8) -> Name {
        let text = [
            b'v',
            b'a'.wrapping_add(index / 26 % 26),
            b'a'.wrapping_add(index % 26),
        ];
        Name::from_bytes(&text).unwrap()
    }

    fn key(byte: u8) -> KeyRecord {
        let mut bytes = vec![byte; 1952];
        bytes[40] = 1;
        KeyRecord {
            key: AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).unwrap(),
            since: 1,
        }
    }

    fn record(account: Address, label: Name, status: ValidatorStatus) -> ValidatorRecord {
        ValidatorRecord {
            account,
            name: label,
            keys: ValidatorKeys {
                consensus: key(account.as_bytes()[0]),
                node: key(account.as_bytes()[1]),
                pending_consensus: None,
            },
            status,
            resigned: 0,
            terms: None,
            registered: 1,
            production: Default::default(),
        }
    }

    fn set_of(entries: &[(Address, Name, ValidatorStatus)]) -> ValidatorSet {
        let mut set = ValidatorSet::new();
        for (account, label, status) in entries {
            set.put(record(*account, label.clone(), *status));
        }
        set
    }

    fn accounts_of(ranked: &[RankedValidator]) -> Vec<Address> {
        ranked.iter().map(|entry| entry.account).collect()
    }

    #[test]
    fn equal_weights_rank_by_ascending_address() {
        // Names run against the addresses, and the insertion order is scrambled.
        let set = set_of(&[
            (address(9, 0), name(0), ValidatorStatus::Active),
            (address(3, 0), name(1), ValidatorStatus::Active),
            (address(7, 0), name(2), ValidatorStatus::Active),
            (address(3, 1), name(3), ValidatorStatus::Active),
            (address(1, 255), name(4), ValidatorStatus::Active),
        ]);
        let ranked = rank_by_weight(&set, &BTreeMap::new());
        assert_eq!(
            accounts_of(&ranked),
            vec![
                address(1, 255),
                address(3, 0),
                address(3, 1),
                address(7, 0),
                address(9, 0)
            ]
        );
        assert!(ranked.iter().all(|entry| entry.weight == Amount::ZERO));
    }

    #[test]
    fn weight_ranks_before_the_address_and_ties_fall_back_to_it() {
        let set = set_of(&[
            (address(1, 0), name(0), ValidatorStatus::Active),
            (address(2, 0), name(1), ValidatorStatus::Active),
            (address(3, 0), name(2), ValidatorStatus::Active),
            (address(4, 0), name(3), ValidatorStatus::Active),
            (address(5, 0), name(4), ValidatorStatus::Active),
        ]);
        let weights = BTreeMap::from([
            (name(0), Amount::new(10)),
            (name(1), Amount::new(30)),
            (name(2), Amount::new(10)),
            (name(3), Amount::new(30)),
            // name(4) has no weight at all.
        ]);
        let ranked = rank_by_weight(&set, &weights);
        assert_eq!(
            accounts_of(&ranked),
            vec![
                address(2, 0),
                address(4, 0),
                address(1, 0),
                address(3, 0),
                address(5, 0)
            ]
        );
        assert_eq!(ranked.first().map(|e| e.weight), Some(Amount::new(30)));
        assert_eq!(ranked.last().map(|e| e.weight), Some(Amount::ZERO));
        assert_eq!(ranked.first().map(|e| e.name.clone()), Some(name(1)));
    }

    #[test]
    fn a_resigned_validator_is_not_ranked_whatever_its_weight() {
        let set = set_of(&[
            (address(1, 0), name(0), ValidatorStatus::ResignedTemporarily),
            (address(2, 0), name(1), ValidatorStatus::Active),
            (address(3, 0), name(2), ValidatorStatus::ResignedPermanently),
            (address(4, 0), name(3), ValidatorStatus::Active),
        ]);
        let weights = BTreeMap::from([
            (name(0), Amount::new(1_000)),
            (name(2), Amount::new(2_000)),
            (name(3), Amount::new(1)),
        ]);
        let ranked = rank_by_weight(&set, &weights);
        assert_eq!(accounts_of(&ranked), vec![address(4, 0), address(2, 0)]);
        // The ranking of every registered validator keeps them, by the same order.
        let all = rank_all_by_weight(&set, &weights);
        assert_eq!(
            accounts_of(&all),
            vec![address(3, 0), address(1, 0), address(4, 0), address(2, 0)]
        );
    }

    #[test]
    fn the_seats_are_the_first_active_validators_and_too_few_is_round_start_failed() {
        let entries: Vec<(Address, Name, ValidatorStatus)> = (0..5u8)
            .map(|i| (address(i + 1, 0), name(i), ValidatorStatus::Active))
            .collect();
        let ranked = rank_by_weight(&set_of(&entries), &BTreeMap::new());
        assert_eq!(
            seat(&ranked, 3).unwrap(),
            vec![address(1, 0), address(2, 0), address(3, 0)]
        );
        assert_eq!(seat(&ranked, 5).unwrap().len(), 5);
        let refusal = StateError::Refused(Refusal::RoundStartFailed);
        assert_eq!(seat(&ranked, 6), Err(refusal.clone()));
        assert_eq!(seat(&[], 1), Err(refusal.clone()));
        assert_eq!(seat(&ranked, 0), Err(refusal));
    }

    #[test]
    fn the_ranking_of_a_ledger_without_votes_is_by_ascending_address() {
        // The state after the genesis block: no account has voted, every weight is 0.
        let mut ledger = Ledger::new();
        for i in 0..53u8 {
            let account = address(250u8.wrapping_sub(i * 3), i);
            ledger
                .parts_mut()
                .validators
                .put(record(account, name(i), ValidatorStatus::Active));
        }
        let rules = VoteWeightRules {
            supply_threshold_basis_points: 500,
        };
        let ranked = rank_validators(&ledger, &rules).unwrap();
        assert_eq!(ranked.len(), 53);
        let mut ascending = accounts_of(&ranked);
        ascending.sort();
        assert_eq!(accounts_of(&ranked), ascending);
    }
}
