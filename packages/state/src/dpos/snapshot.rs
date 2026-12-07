//! The weights of the validators at a round's snapshot (`docs/spec/votes.md`, sections 2 to 4).
//!
//! The ledger keeps the weights incrementally, without the supply threshold or the exclusion of
//! validator accounts ([`VoteWeights`](crate::accounts::VoteWeights)), and an ordered index of the
//! ROOT balances of the voting accounts. At a snapshot the threshold `floor(S ×
//! voteWeight.supplyThresholdBasisPoints / 10,000)`, with `S = issued(ROOT) − burned(ROOT)`, is
//! computed once and
//! [`VoteWeights::at_snapshot`](crate::accounts::VoteWeights::at_snapshot) takes out the shares of
//! the accounts whose balance exceeds it and of the validator accounts. The exclusion rule lives
//! there and nowhere else: the 302-record corpus and the vote verdicts test that function, and the result equals the
//! specification's function of the accounts alone (P-ID7): a balance exactly at the threshold still
//! counts, a validator account carries no weight at any time, and the vote of an account above the
//! threshold stays recorded.

use std::collections::BTreeMap;

use heartwood_primitives::{Amount, Name};

use crate::accounts::{VoteWeightRules, supply_threshold};
use crate::errors::StateError;
use crate::ledger::Ledger;

/// The weights of a round's snapshot with the numbers they were taken at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    /// `S = issued(ROOT) − burned(ROOT)` at the snapshot.
    pub supply: Amount,
    /// `floor(S × supplyThresholdBasisPoints / 10,000)`.
    pub threshold: Amount,
    /// The weight of each validator name; a name with no weight is absent.
    pub weights: BTreeMap<Name, Amount>,
}

/// `floor(supply × basis_points / 10,000)` with a 256-bit product
/// ([`supply_threshold`]).
pub fn threshold_of(supply: Amount, basis_points: u16) -> Result<Amount, StateError> {
    supply_threshold(supply, basis_points)
}

/// The snapshot of `ledger` as it stands: the threshold from the supply counters, the weights from
/// [`VoteWeights::at_snapshot`](crate::accounts::VoteWeights::at_snapshot).
pub fn take_snapshot(ledger: &Ledger, rules: &VoteWeightRules) -> Result<Snapshot, StateError> {
    let supply = ledger.supply().root_supply()?;
    let threshold = threshold_of(supply, rules.supply_threshold_basis_points)?;
    let weights = ledger.vote_weights().at_snapshot(ledger, rules)?;
    Ok(Snapshot {
        supply,
        threshold,
        weights,
    })
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::type_complexity)]
mod tests {
    use super::*;
    use crate::accounts::vote_weights::is_validator_account;
    use crate::accounts::{Account, VoteEntry, VoteWeights, split_shares};
    use crate::validators::{
        KeyRecord, ValidatorKeys, ValidatorRecord, ValidatorSet, ValidatorStatus,
    };
    use heartwood_primitives::{Address, AnyPublicKey, AssetId, SchemeId};

    /// A small deterministic generator (xorshift64*), so a failing case is reproducible.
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

    fn name(text: &str) -> Name {
        Name::from_bytes(text.as_bytes()).unwrap()
    }

    fn address(byte: u8) -> Address {
        Address::from_bytes([byte; 32])
    }

    fn key(byte: u8) -> KeyRecord {
        let mut bytes = vec![byte; 1952];
        bytes[40] = 1;
        KeyRecord {
            key: AnyPublicKey::from_bytes(SchemeId::MlDsa65, &bytes).unwrap(),
            since: 1,
        }
    }

    fn validator(byte: u8, label: &str, status: ValidatorStatus) -> ValidatorRecord {
        ValidatorRecord {
            account: address(byte),
            name: name(label),
            keys: ValidatorKeys {
                consensus: key(byte),
                node: key(byte.wrapping_add(1)),
                pending_consensus: None,
            },
            status,
            resigned: 0,
            terms: None,
            registered: 1,
            production: Default::default(),
        }
    }

    fn entries(pairs: &[(&str, u16)]) -> Vec<VoteEntry> {
        pairs
            .iter()
            .map(|(label, basis_points)| VoteEntry {
                validator: name(label),
                basis_points: *basis_points,
            })
            .collect()
    }

    fn account_with(byte: u8, balance: u128, vote: Option<Vec<VoteEntry>>) -> Account {
        let mut account = Account::empty(address(byte));
        if balance > 0 {
            account.credit(AssetId::ROOT, Amount::new(balance)).unwrap();
        }
        account.set_vote(vote);
        account
    }

    #[test]
    fn the_threshold_is_the_floor_of_the_supply_share() {
        let supply = Amount::new(10u128.pow(26));
        assert_eq!(
            threshold_of(supply, 500).unwrap(),
            Amount::new(5 * 10u128.pow(24))
        );
        // votes.md section 5: S = 10^26 - 1 gives 4,999,999,999,999,999,999,999,999.
        let supply = Amount::new(10u128.pow(26) - 1);
        assert_eq!(
            threshold_of(supply, 500).unwrap(),
            Amount::new(5 * 10u128.pow(24) - 1)
        );
        // The product is 256 bits wide: the largest supply does not overflow.
        assert_eq!(threshold_of(Amount::MAX, 10_000).unwrap(), Amount::MAX);
        assert_eq!(threshold_of(Amount::MAX, 0).unwrap(), Amount::ZERO);
    }

    #[test]
    fn a_split_gives_the_leftover_units_to_the_first_entries() {
        // votes.md section 5: 100,000,001 over twenty entries of 500 basis points.
        let twenty: Vec<(String, u16)> = (b'a'..=b't')
            .map(|letter| ((letter as char).to_string(), 500))
            .collect();
        let pairs: Vec<(&str, u16)> = twenty.iter().map(|(n, bp)| (n.as_str(), *bp)).collect();
        let shares = split_shares(Amount::new(100_000_001), &entries(&pairs)).unwrap();
        assert_eq!(shares.first(), Some(&Amount::new(5_000_001)));
        assert!(shares.iter().skip(1).all(|s| *s == Amount::new(5_000_000)));

        // 36 entries of 189 and 17 of 188 over 1,000,000,007: the first seven get the units.
        let labels: Vec<String> = (0..53u8)
            .map(|i| format!("{}{}", (b'a' + i / 26) as char, (b'a' + i % 26) as char))
            .collect();
        let pairs: Vec<(&str, u16)> = labels
            .iter()
            .enumerate()
            .map(|(i, l)| (l.as_str(), if i < 36 { 189 } else { 188 }))
            .collect();
        let shares = split_shares(Amount::new(1_000_000_007), &entries(&pairs)).unwrap();
        let expected: Vec<u128> = (0..53)
            .map(|i| match i {
                0..=6 => 18_900_001,
                7..=35 => 18_900_000,
                _ => 18_800_000,
            })
            .collect();
        let got: Vec<u128> = shares.iter().map(|s| s.units()).collect();
        assert_eq!(got, expected);
        assert_eq!(
            got.iter().sum::<u128>(),
            1_000_000_007,
            "the shares sum to the balance"
        );
    }

    #[test]
    fn a_split_of_the_largest_balance_does_not_overflow() {
        let shares = split_shares(
            Amount::MAX,
            &entries(&[("a", 3_333), ("b", 3_333), ("c", 3_334)]),
        )
        .unwrap();
        let mut total = Amount::ZERO;
        for share in shares {
            total = total.checked_add(share).unwrap();
        }
        assert_eq!(total, Amount::MAX);
    }

    #[test]
    fn a_split_of_a_vote_that_does_not_sum_to_ten_thousand_is_refused() {
        // 100 units over 6,000 basis points leaves 40 over for one entry: more than the entries.
        let result = split_shares(Amount::new(100), &entries(&[("a", 6_000)]));
        assert!(matches!(result, Err(StateError::Invariant(_))));
    }

    #[test]
    fn the_split_equals_the_vector_records() {
        let text = include_str!("../../../../vectors/id/I08.jsonl");
        let mut checked = 0;
        for line in text.lines() {
            let record: serde_json::Value = serde_json::from_str(line).unwrap();
            if record["op"] != "vote_split" {
                continue;
            }
            let balance = Amount::parse(record["input"]["balance"].as_str().unwrap()).unwrap();
            let basis_points: Vec<u16> = record["input"]["basis_points"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| u16::try_from(v.as_u64().unwrap()).unwrap())
                .collect();
            // Names only order the entries; they follow the body order here.
            let list: Vec<VoteEntry> = basis_points
                .iter()
                .enumerate()
                .map(|(i, bp)| {
                    let i = u8::try_from(i).unwrap();
                    VoteEntry {
                        validator: name(&format!(
                            "{}{}",
                            (b'a' + i / 26) as char,
                            (b'a' + i % 26) as char
                        )),
                        basis_points: *bp,
                    }
                })
                .collect();
            let shares = split_shares(balance, &list).unwrap();
            let expected: Vec<Amount> = record["output"]["shares"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| Amount::parse(s.as_str().unwrap()).unwrap())
                .collect();
            assert_eq!(shares, expected, "{}", record["note"]);
            checked += 1;
        }
        assert!(checked >= 20, "{checked} vote_split records");
    }

    /// The names the model votes for, with the validators that carry them. `a` to `h`; the odd
    /// ones are resigned permanently or temporarily, to exercise "not ranked, still votable".
    fn model_validators() -> ValidatorSet {
        let mut set = ValidatorSet::new();
        for (i, label) in ["a", "b", "c", "d", "e", "f", "g", "h"].iter().enumerate() {
            let byte = u8::try_from(200usize + i).unwrap();
            let status = match i {
                5 => ValidatorStatus::ResignedTemporarily,
                6 => ValidatorStatus::ResignedPermanently,
                _ => ValidatorStatus::Active,
            };
            set.put(validator(byte, label, status));
        }
        set
    }

    fn random_vote(rng: &mut Rng) -> Vec<VoteEntry> {
        let labels = ["a", "b", "c", "d", "e", "f", "g", "h"];
        let count = 1 + usize::try_from(rng.below(8)).unwrap();
        let mut picked: Vec<&str> = labels.to_vec();
        while picked.len() > count {
            let drop = usize::try_from(rng.below(picked.len() as u64)).unwrap();
            picked.remove(drop);
        }
        let mut left = 10_000u16;
        let mut pairs = Vec::new();
        for (i, label) in picked.iter().enumerate() {
            let share = if i + 1 == picked.len() {
                left
            } else {
                let most = left - u16::try_from(picked.len() - i - 1).unwrap();
                1 + u16::try_from(rng.below(u64::from(most))).unwrap()
            };
            left -= share;
            pairs.push((*label, share));
        }
        entries(&pairs)
    }

    fn random_balance(rng: &mut Rng, threshold: u128) -> u128 {
        match rng.below(6) {
            0 => 0,
            1 => u128::from(rng.below(1_000)),
            2 => threshold,
            3 => threshold.saturating_add(1),
            4 => threshold.saturating_sub(1),
            _ => u128::from(rng.next()) * u128::from(rng.below(1 << 20) + 1),
        }
    }

    /// The accounts of a model chain, the incremental weights the ledger keeps for them (the real
    /// [`VoteWeights`], with no exclusion applied) and the specification's function of the
    /// accounts alone.
    struct Model {
        accounts: BTreeMap<Address, Account>,
        incremental: VoteWeights,
        validators: ValidatorSet,
    }

    impl Model {
        fn shares(account: &Account) -> Vec<(Name, Amount)> {
            let Some(vote) = account.vote() else {
                return Vec::new();
            };
            let shares = split_shares(account.balance(AssetId::ROOT), vote).unwrap();
            vote.iter()
                .zip(shares)
                .map(|(entry, share)| (entry.validator.clone(), share))
                .collect()
        }

        /// What the ledger does for a changed account: the old contribution out, the new one in.
        fn put(&mut self, account: Account) {
            let old = self.accounts.get(account.address()).cloned();
            self.incremental
                .account_changed(old.as_ref(), Some(&account))
                .unwrap();
            self.accounts.insert(*account.address(), account);
        }

        fn by_definition(&self, threshold: Amount) -> BTreeMap<Name, Amount> {
            let mut weights: BTreeMap<Name, Amount> = BTreeMap::new();
            for account in self.accounts.values() {
                if is_validator_account(&self.validators, account.address()) {
                    continue;
                }
                if account.balance(AssetId::ROOT) > threshold {
                    continue;
                }
                for (validator, share) in Model::shares(account) {
                    if share == Amount::ZERO {
                        continue;
                    }
                    let weight = weights.entry(validator).or_insert(Amount::ZERO);
                    *weight = weight.checked_add(share).unwrap();
                }
            }
            weights
        }

        fn snapshot(&self, supply: u128, basis_points: u16) -> BTreeMap<Name, Amount> {
            self.snapshot_of(&self.incremental, supply, basis_points)
        }

        /// The shared snapshot function over `incremental`, with this model's accounts.
        fn snapshot_of(
            &self,
            incremental: &VoteWeights,
            supply: u128,
            basis_points: u16,
        ) -> BTreeMap<Name, Amount> {
            let rules = VoteWeightRules {
                supply_threshold_basis_points: basis_points,
            };
            incremental
                .at_snapshot_with(
                    Amount::new(supply),
                    &rules,
                    |address| self.accounts.get(address),
                    |address| is_validator_account(&self.validators, address),
                    self.validators.iter().map(|record| record.account),
                )
                .unwrap()
        }
    }

    fn zero_free(map: &BTreeMap<Name, Amount>) -> BTreeMap<Name, Amount> {
        map.iter()
            .filter(|(_, weight)| **weight != Amount::ZERO)
            .map(|(n, w)| (n.clone(), *w))
            .collect()
    }

    /// P-ID7 at the level of the snapshot rule: the incremental weights with the voters above the
    /// threshold taken out equal the specification's function of the accounts alone, after random
    /// balance and vote changes, a moving supply, and reverts to an earlier round boundary.
    #[test]
    fn the_incremental_snapshot_equals_the_function_of_the_accounts() {
        let mut checked_snapshots = 0u32;
        let mut cases_with_exclusion = 0u32;
        for case in 0..2_000u64 {
            let mut rng =
                Rng(0x9E37_79B9_7F4A_7C15 ^ (case + 1).wrapping_mul(0xD1B5_4A32_D192_ED03));
            let mut supply = 1 + u128::from(rng.next()) * u128::from(rng.below(1 << 16) + 1);
            let basis_points = [500u16, 500, 500, 0, 1, 123, 4_999, 10_000]
                [usize::try_from(rng.below(8)).unwrap()];
            let mut model = Model {
                accounts: BTreeMap::new(),
                incremental: VoteWeights::new(),
                validators: model_validators(),
            };
            let mut boundary: Option<(BTreeMap<Address, Account>, VoteWeights, u128)> = None;
            let mut excluded_seen = false;
            for step in 0..24 {
                let threshold = threshold_of(Amount::new(supply), basis_points).unwrap();
                // A change to an account: a new balance and a new (or no) vote. Addresses 1 to 12
                // are ordinary accounts, 200 to 207 are the validators' own accounts.
                let byte = if rng.below(10) == 0 {
                    200 + u8::try_from(rng.below(8)).unwrap()
                } else {
                    1 + u8::try_from(rng.below(12)).unwrap()
                };
                let balance = random_balance(&mut rng, threshold.units());
                let vote = (rng.below(4) != 0).then(|| random_vote(&mut rng));
                model.put(account_with(byte, balance, vote));
                if rng.below(3) == 0 {
                    // The supply moves with issuance and burns.
                    supply = supply.saturating_add(u128::from(rng.below(1 << 40))).max(1);
                }
                // A round boundary: snapshot, and keep it as the state to revert to.
                if step % 4 == 3 {
                    let threshold = threshold_of(Amount::new(supply), basis_points).unwrap();
                    let from_index = model.snapshot(supply, basis_points);
                    let from_scratch = model.by_definition(threshold);
                    assert_eq!(from_index, from_scratch, "case {case} step {step}");
                    assert_eq!(zero_free(&from_scratch), from_scratch);
                    let unexcluded: BTreeMap<Name, Amount> = model
                        .incremental
                        .iter()
                        .map(|(n, w)| (n.clone(), *w))
                        .collect();
                    excluded_seen |= zero_free(&unexcluded) != from_scratch;
                    checked_snapshots += 1;
                    boundary = Some((model.accounts.clone(), model.incremental.clone(), supply));
                }
                // A revert across a round boundary: the state of the boundary comes back whole.
                if step % 7 == 6
                    && let Some((accounts, incremental, old_supply)) = boundary.clone()
                {
                    model.accounts = accounts;
                    model.incremental = incremental;
                    supply = old_supply;
                    let threshold = threshold_of(Amount::new(supply), basis_points).unwrap();
                    assert_eq!(
                        model.snapshot(supply, basis_points),
                        model.by_definition(threshold),
                        "case {case} after a revert at step {step}"
                    );
                    checked_snapshots += 1;
                }
            }
            if excluded_seen {
                cases_with_exclusion += 1;
            }
        }
        assert!(checked_snapshots >= 15_000, "{checked_snapshots} snapshots");
        assert!(
            cases_with_exclusion >= 500,
            "only {cases_with_exclusion} cases had a voter above the threshold"
        );
    }

    /// A model of `accounts` over the validators of the kit.
    fn small_model(accounts: Vec<Account>) -> Model {
        let mut model = Model {
            accounts: BTreeMap::new(),
            incremental: VoteWeights::new(),
            validators: model_validators(),
        };
        for account in accounts {
            model.put(account);
        }
        model
    }

    #[test]
    fn a_balance_exactly_at_the_threshold_counts_and_one_above_does_not() {
        // A supply of 20,000 at 500 basis points: a threshold of 1,000.
        let at = account_with(1, 1_000, Some(entries(&[("a", 10_000)])));
        let over = account_with(2, 1_001, Some(entries(&[("a", 10_000)])));
        let model = small_model(vec![at, over]);
        assert_eq!(
            model.incremental.weight(&name("a")),
            Amount::new(2_001),
            "the incremental weight has no exclusion"
        );
        let weights = model.snapshot(20_000, 500);
        assert_eq!(weights.get(&name("a")), Some(&Amount::new(1_000)));
        // Everything above removed: the name disappears, it does not stay at 0.
        let all_gone = small_model(vec![account_with(
            2,
            1_001,
            Some(entries(&[("a", 10_000)])),
        )]);
        assert!(all_gone.snapshot(20_000, 500).is_empty());
    }

    #[test]
    fn a_validator_account_that_holds_a_vote_carries_no_weight() {
        // Account 200 is the account of the active validator `a`; account 1 is an ordinary voter.
        let model = small_model(vec![
            account_with(200, 700, Some(entries(&[("b", 10_000)]))),
            account_with(1, 500, Some(entries(&[("c", 10_000)]))),
        ]);
        let weights = model.snapshot(1_000_000, 500);
        assert_eq!(weights.get(&name("b")), None);
        assert_eq!(weights.get(&name("c")), Some(&Amount::new(500)));
        assert_eq!(weights, model.by_definition(Amount::new(50_000)));
    }

    #[test]
    fn weights_that_do_not_match_the_accounts_are_an_invariant_error() {
        // The incremental weights were built from a smaller balance than the account now holds.
        let small = small_model(vec![account_with(2, 5, Some(entries(&[("a", 10_000)])))]);
        let grown = small_model(vec![account_with(
            2,
            1_001,
            Some(entries(&[("a", 10_000)])),
        )]);
        // At a supply of 20 the threshold is 1: the indexed voter (balance 5) is above it, but the
        // account the lookup returns holds 1,001 and is not in the index at that balance.
        let result = small.incremental.at_snapshot_with(
            Amount::new(20),
            &VoteWeightRules {
                supply_threshold_basis_points: 500,
            },
            |address| grown.accounts.get(address),
            |_| false,
            std::iter::empty(),
        );
        assert!(matches!(result, Err(StateError::Invariant(_))));
    }
}
