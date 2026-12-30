//! Vote weights (`docs/spec/votes.md`, sections 2 to 4; `state.md`, Vote weight).
//!
//! Group ID2-C. A validator's weight is the sum of the shares of the voting accounts that are
//! eligible: not a validator account, and, at a round's snapshot, a ROOT balance that does not
//! exceed `floor(S × voteWeight.supplyThresholdBasisPoints / 10,000)` with `S = issued(ROOT) −
//! burned(ROOT)`. Weights are a pure function of the state ([`vote_weights_at_snapshot`]); the
//! incremental [`VoteWeights`] the ledger keeps between snapshots must equal it after every block,
//! and CSD-2 does not contain them. All arithmetic is checked `u128` with 256-bit products.
//!
//! The incremental weights hold, for every validator name, the sum of the shares of every account
//! that has a vote and a ROOT balance, with no exclusion applied, and an ordered index of those
//! balances. The exclusions are made at the snapshot, from the current records: the voters above
//! the threshold (at most 19, found through the index) and the validator accounts (a few hundred
//! records at most, none of which holds a vote while the rules hold). Keeping the weights free of
//! the validator standing means the ledger's hook needs only the account before and after, and an
//! undo that restores an account and a validator record together cannot leave them out of step.
//! The ledger calls [`VoteWeights::account_changed`] for every account a transaction or a block
//! touched, and for every account an undo puts back, so the weights follow the records exactly.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use heartwood_crypto::Params;
use heartwood_primitives::{Address, Amount, AssetId, Name};

use super::account::{Account, VoteEntry};
use crate::errors::StateError;
use crate::ledger::Ledger;
use crate::validators::{ValidatorSet, ValidatorStatus};

/// The basis points that a vote's entries sum to; the denominator of a share.
const BASIS_POINTS: u128 = 10_000;

/// The milestone value the weights read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VoteWeightRules {
    /// `voteWeight.supplyThresholdBasisPoints`: 500 at the fresh genesis.
    pub supply_threshold_basis_points: u16,
}

impl VoteWeightRules {
    /// The rules of the milestone `params`; a missing value is an invariant error (a node checks
    /// that the milestone is complete before it starts).
    pub fn from_params(params: &Params) -> Result<VoteWeightRules, StateError> {
        let supply_threshold_basis_points =
            params
                .supply_threshold_basis_points
                .ok_or(StateError::Invariant(
                    "voteWeight.supplyThresholdBasisPoints is unset",
                ))?;
        Ok(VoteWeightRules {
            supply_threshold_basis_points,
        })
    }
}

/// Whether `address` is a validator account: a registered validator that has not resigned
/// permanently. Such an account cannot vote and carries no weight (`votes.md`, section 1.2 rule 1
/// and section 2). A temporary resignation keeps the restriction; a permanent one ends it.
pub fn is_validator_account(validators: &ValidatorSet, address: &Address) -> bool {
    validators
        .get(address)
        .is_some_and(|record| record.status != ValidatorStatus::ResignedPermanently)
}

/// The shares of `account`'s ROOT balance over its vote, by validator name, in body order; empty
/// when it has no vote or no ROOT. The one place the split is applied to an account, for the
/// incremental weights and for the pure function alike.
fn shares_of(account: &Account) -> Result<Vec<(&Name, Amount)>, StateError> {
    let Some(vote) = account.vote() else {
        return Ok(Vec::new());
    };
    let balance = account.balance(AssetId::ROOT);
    if balance == Amount::ZERO {
        return Ok(Vec::new());
    }
    let shares = split_shares(balance, vote)?;
    Ok(vote
        .iter()
        .map(|entry| &entry.validator)
        .zip(shares)
        .collect())
}

/// The incremental vote weights: for each validator name, the sum of the shares of every account
/// that has a vote and a ROOT balance, with no exclusion applied; and the ordered index of the
/// ROOT balances of those accounts, from which the accounts above a threshold are found (at most
/// 19 can exceed 5 % of the supply).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VoteWeights {
    weights: BTreeMap<Name, Amount>,
    voter_balances: BTreeSet<(Amount, Address)>,
}

/// Whether two lists of shares name the same validators, each once and ascending: the lists of an
/// account whose balance alone changed.
fn same_names(old: &[(&Name, Amount)], new: &[(&Name, Amount)]) -> bool {
    old.len() == new.len()
        && old.iter().zip(new).all(|(a, b)| a.0 == b.0)
        && old.is_sorted_by(|a, b| a.0 < b.0)
}

/// What one account puts into the weights: its shares by validator name and its entry in the
/// ordered index of balances.
struct Contribution<'a> {
    shares: Vec<(&'a Name, Amount)>,
    index: Option<(Amount, Address)>,
}

impl<'a> Contribution<'a> {
    const NONE: Contribution<'a> = Contribution {
        shares: Vec::new(),
        index: None,
    };

    /// The contribution of `account`: nothing when it has no vote or holds no ROOT (a balance of
    /// 0 has no shares and can never exceed a threshold).
    fn of(account: &'a Account) -> Result<Contribution<'a>, StateError> {
        let shares = shares_of(account)?;
        if shares.is_empty() {
            return Ok(Contribution::NONE);
        }
        Ok(Contribution {
            shares,
            index: Some((account.balance(AssetId::ROOT), *account.address())),
        })
    }
}

impl VoteWeights {
    /// No weights.
    pub fn new() -> VoteWeights {
        VoteWeights::default()
    }

    /// The weights of the accounts `accounts`, from scratch. This is how the records of a stored
    /// state are imported; it equals the weights that [`account_changed`](Self::account_changed)
    /// keeps.
    pub fn rebuild<'a>(
        accounts: impl IntoIterator<Item = &'a Account>,
    ) -> Result<VoteWeights, StateError> {
        let mut weights = VoteWeights::new();
        for account in accounts {
            weights.account_changed(None, Some(account))?;
        }
        Ok(weights)
    }

    /// The weight of `validator` summed over every account with a vote, before the threshold and
    /// before the exclusion of validator accounts; 0 when nobody votes for it. The snapshot
    /// ([`at_snapshot`](Self::at_snapshot)) is what the ranking reads.
    pub fn weight(&self, validator: &Name) -> Amount {
        self.weights.get(validator).copied().unwrap_or(Amount::ZERO)
    }

    /// The validators with such a weight above 0, ascending by name.
    pub fn iter(&self) -> impl Iterator<Item = (&Name, &Amount)> {
        self.weights.iter()
    }

    /// An account changed from `before` to `after` (`None` for absent): take the old
    /// contribution out and put the new one in. The ledger calls it for every account a
    /// transaction or a block touched, with the account's images before and after, and again when
    /// an undo restores one (`before` the account as it is, `after` as it is put back). The
    /// validator standing plays no part, so the call needs nothing but the two images.
    ///
    /// The call changes nothing when it returns an error: a weight that would go below 0, an old
    /// contribution that is not in the index, a new one that already is, or two images of
    /// different addresses.
    pub fn account_changed(
        &mut self,
        before: Option<&Account>,
        after: Option<&Account>,
    ) -> Result<(), StateError> {
        if let (Some(before), Some(after)) = (before, after)
            && before.address() != after.address()
        {
            return Err(StateError::Invariant(
                "vote weights: an account changed into another address",
            ));
        }
        let old = match before {
            Some(account) => Contribution::of(account)?,
            None => Contribution::NONE,
        };
        let new = match after {
            Some(account) => Contribution::of(account)?,
            None => Contribution::NONE,
        };
        if old.index == new.index && old.shares == new.shares {
            return Ok(());
        }

        // The new weight of every name either side mentions, ascending by name, computed before
        // anything is written.
        let next = if same_names(&old.shares, &new.shares) {
            (old.shares.iter().zip(&new.shares))
                .map(|(&(name, sub), &(_, add))| Ok((name, self.moved(name, add, sub)?)))
                .collect::<Result<Vec<_>, StateError>>()?
        } else {
            self.moved_names(&old.shares, &new.shares)?
        };
        if let Some(entry) = &old.index
            && !self.voter_balances.contains(entry)
        {
            return Err(StateError::Invariant(
                "vote weights: a voter is missing from the balance index",
            ));
        }
        if let Some(entry) = &new.index
            && old.index.as_ref() != Some(entry)
            && self.voter_balances.contains(entry)
        {
            return Err(StateError::Invariant(
                "vote weights: a voter is already in the balance index",
            ));
        }

        // Nothing below can fail.
        for (name, weight) in next {
            if weight == Amount::ZERO {
                self.weights.remove(name);
            } else if let Some(held) = self.weights.get_mut(name) {
                *held = weight;
            } else {
                self.weights.insert(name.clone(), weight);
            }
        }
        if let Some(entry) = &old.index {
            self.voter_balances.remove(entry);
        }
        if let Some(entry) = new.index {
            self.voter_balances.insert(entry);
        }
        Ok(())
    }

    /// The weight of `name` with `add` put in and `sub` taken out, in this order.
    fn moved(&self, name: &Name, add: Amount, sub: Amount) -> Result<Amount, StateError> {
        (self.weight(name).checked_add(add)?)
            .checked_sub(sub)
            .ok_or(StateError::Invariant(
                "vote weights: a weight would go below 0",
            ))
    }

    /// The new weights of the names of two different votes, ascending by name.
    fn moved_names<'a>(
        &self,
        old: &[(&'a Name, Amount)],
        new: &[(&'a Name, Amount)],
    ) -> Result<Vec<(&'a Name, Amount)>, StateError> {
        let mut deltas: BTreeMap<&Name, (Amount, Amount)> = BTreeMap::new();
        for &(name, share) in old {
            let entry = deltas.entry(name).or_default();
            entry.1 = entry.1.checked_add(share)?;
        }
        for &(name, share) in new {
            let entry = deltas.entry(name).or_default();
            entry.0 = entry.0.checked_add(share)?;
        }
        (deltas.into_iter())
            .map(|(name, (add, sub))| Ok((name, self.moved(name, add, sub)?)))
            .collect()
    }

    /// The accounts whose ROOT balance exceeds `threshold`, found through the ordered index (only
    /// the entries above it are visited), ascending by address.
    pub fn voters_above(&self, threshold: Amount) -> Vec<Address> {
        let last_at_threshold = (threshold, Address::from_bytes([0xff; 32]));
        let mut voters: Vec<Address> = self
            .voter_balances
            .range((Bound::Excluded(last_at_threshold), Bound::Unbounded))
            .map(|(_, address)| *address)
            .collect();
        voters.sort();
        voters
    }

    /// The weights at a round's snapshot from the incremental ones: the contributions of the
    /// voters above the threshold and of the validator accounts that hold a vote are subtracted.
    /// `S`, the accounts and the validators are read from `ledger`.
    pub fn at_snapshot(
        &self,
        ledger: &Ledger,
        rules: &VoteWeightRules,
    ) -> Result<BTreeMap<Name, Amount>, StateError> {
        let supply = ledger.supply().root_supply()?;
        self.at_snapshot_with(
            supply,
            rules,
            |address| ledger.account(address),
            |address| is_validator_account(ledger.validators(), address),
            ledger
                .validators()
                .iter()
                .map(|record| record.account)
                .collect::<Vec<_>>(),
        )
    }

    /// [`at_snapshot`](Self::at_snapshot) over a supply `supply`, a lookup of accounts, a test of
    /// who is a validator account and the addresses of the registered validators (the accounts
    /// that could be validator accounts).
    pub fn at_snapshot_with<'a>(
        &self,
        supply: Amount,
        rules: &VoteWeightRules,
        account_of: impl Fn(&Address) -> Option<&'a Account>,
        is_validator: impl Fn(&Address) -> bool,
        validators: impl IntoIterator<Item = Address>,
    ) -> Result<BTreeMap<Name, Amount>, StateError> {
        let threshold = supply_threshold(supply, rules.supply_threshold_basis_points)?;
        let above: BTreeSet<Address> = self.voters_above(threshold).into_iter().collect();
        let mut excluded = above.clone();
        for address in validators {
            if is_validator(&address) {
                excluded.insert(address);
            }
        }
        let mut weights = self.weights.clone();
        for address in excluded {
            let Some(account) = account_of(&address) else {
                if above.contains(&address) {
                    return Err(StateError::Invariant(
                        "vote weights: an indexed voter has no account",
                    ));
                }
                continue;
            };
            let shares = shares_of(account)?;
            if shares.is_empty() {
                continue;
            }
            // The excluded account is in the index with its balance, or the records and the
            // weights have drifted apart.
            if !self
                .voter_balances
                .contains(&(account.balance(AssetId::ROOT), address))
            {
                return Err(StateError::Invariant(
                    "vote weights: an excluded voter is missing from the balance index",
                ));
            }
            for (name, share) in shares {
                let weight = weights.get(name).copied().unwrap_or(Amount::ZERO);
                let rest = weight.checked_sub(share).ok_or(StateError::Invariant(
                    "vote weights: a snapshot weight would go below 0",
                ))?;
                if rest == Amount::ZERO {
                    weights.remove(name);
                } else {
                    weights.insert(name.clone(), rest);
                }
            }
        }
        Ok(weights)
    }

    /// Check the weights against the accounts `accounts`: they equal [`VoteWeights::rebuild`].
    /// Used by the records' import and by tests.
    pub fn check<'a>(
        &self,
        accounts: impl IntoIterator<Item = &'a Account>,
    ) -> Result<(), StateError> {
        if *self == VoteWeights::rebuild(accounts)? {
            Ok(())
        } else {
            Err(StateError::Invariant(
                "the incremental vote weights differ from the accounts",
            ))
        }
    }
}

/// The share of each entry of a vote (`votes.md`, section 2, The split): entry `i` receives
/// `floor(balance × p_i / 10,000)` with a 256-bit product, and the `r = balance − Σ shares` units
/// left over go one each to the first `r` entries in body order. The shares sum to `balance`.
///
/// Entries whose basis points do not sum to 10,000 are not a vote the rules accept; if the
/// leftover is not smaller than the number of entries the call returns an invariant error.
pub fn split_shares(balance: Amount, entries: &[VoteEntry]) -> Result<Vec<Amount>, StateError> {
    let mut shares = Vec::with_capacity(entries.len());
    let mut total = Amount::ZERO;
    for entry in entries {
        let share = balance.mul_div(u128::from(entry.basis_points), BASIS_POINTS)?;
        total = total.checked_add(share)?;
        shares.push(share);
    }
    let leftover = balance
        .checked_sub(total)
        .ok_or(StateError::Invariant(
            "the shares of a vote exceed the balance",
        ))?
        .units();
    let entries_count = u128::try_from(shares.len())
        .map_err(|_| StateError::Invariant("a vote has more entries than fit 128 bits"))?;
    if leftover > 0 && leftover >= entries_count {
        return Err(StateError::Invariant(
            "the leftover of a vote split is not smaller than the number of entries",
        ));
    }
    let mut remaining = leftover;
    for share in &mut shares {
        if remaining == 0 {
            break;
        }
        // A share is at most the balance, and the shares plus the leftover sum to the balance.
        *share = share.checked_add(Amount::new(1))?;
        remaining = remaining.saturating_sub(1);
    }
    Ok(shares)
}

/// `floor(supply × basis_points / 10,000)` with a 256-bit product (`votes.md`, section 3).
pub fn supply_threshold(supply: Amount, basis_points: u16) -> Result<Amount, StateError> {
    Ok(supply.mul_div(u128::from(basis_points), BASIS_POINTS)?)
}

/// The weight of every validator at a round's snapshot, computed from the accounts alone: the
/// pure function that the incremental weights must equal (`state.md`, Vote weight). Keyed by the
/// validator's name; a name with no weight is absent.
pub fn vote_weights_at_snapshot(
    ledger: &Ledger,
    rules: &VoteWeightRules,
) -> Result<BTreeMap<Name, Amount>, StateError> {
    let supply = ledger.supply().root_supply()?;
    weights_from_accounts(
        ledger.accounts().iter().map(|(_, account)| account),
        |address| is_validator_account(ledger.validators(), address),
        supply,
        rules,
    )
}

/// [`vote_weights_at_snapshot`] over a list of accounts, a test of who is a validator account and
/// a supply `supply`.
pub fn weights_from_accounts<'a>(
    accounts: impl IntoIterator<Item = &'a Account>,
    is_validator_account: impl Fn(&Address) -> bool,
    supply: Amount,
    rules: &VoteWeightRules,
) -> Result<BTreeMap<Name, Amount>, StateError> {
    let threshold = supply_threshold(supply, rules.supply_threshold_basis_points)?;
    let mut weights: BTreeMap<Name, Amount> = BTreeMap::new();
    for account in accounts {
        if is_validator_account(account.address()) || account.balance(AssetId::ROOT) > threshold {
            continue;
        }
        for (name, share) in shares_of(account)? {
            let slot = weights.entry(name.clone()).or_default();
            *slot = slot.checked_add(share)?;
        }
    }
    weights.retain(|_, weight| *weight != Amount::ZERO);
    Ok(weights)
}

// The tests count and index freely; the lints against that guard the rules above.
#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod corpus;

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects, clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    fn address(byte: u8) -> Address {
        Address::from_bytes([byte; 32])
    }

    fn name(text: &str) -> Name {
        Name::new(text).expect("a test name")
    }

    /// Twenty entries `a` to `t` of 500 basis points: the minimum vote.
    fn minimum_vote() -> Vec<VoteEntry> {
        (b'a'..=b't')
            .map(|letter| VoteEntry {
                validator: Name::from_bytes(&[letter]).expect("a letter"),
                basis_points: 500,
            })
            .collect()
    }

    /// 36 entries of 189 basis points followed by 17 of 188 (sum 10,000), names `aa`, `ab`, ...
    fn full_vote() -> Vec<VoteEntry> {
        (0..53u8)
            .map(|index| VoteEntry {
                validator: Name::from_bytes(&[b'a' + index / 26, b'a' + index % 26]).expect("two"),
                basis_points: if index < 36 { 189 } else { 188 },
            })
            .collect()
    }

    fn voter(byte: u8, balance: u128, vote: Option<Vec<VoteEntry>>) -> Account {
        let mut account = Account::empty(address(byte));
        account
            .credit(AssetId::ROOT, Amount::new(balance))
            .expect("a credit");
        account.set_vote(vote);
        account
    }

    fn rules() -> VoteWeightRules {
        VoteWeightRules {
            supply_threshold_basis_points: 500,
        }
    }

    fn units(shares: &[Amount]) -> Vec<u128> {
        shares.iter().map(|share| share.units()).collect()
    }

    /// The change of the weights in its general form alone: every old share summed by name, every
    /// new one, and each weight written anew. [`VoteWeights::account_changed`] must equal it.
    fn changed_in_full(
        weights: &mut VoteWeights,
        before: Option<&Account>,
        after: Option<&Account>,
    ) -> Result<(), StateError> {
        let of = |account: Option<&Account>| match account {
            Some(account) => Contribution::of(account).map(|c| {
                let shares: Vec<(Name, Amount)> = (c.shares.iter())
                    .map(|(name, share)| ((*name).clone(), *share))
                    .collect();
                (shares, c.index)
            }),
            None => Ok((Vec::new(), None)),
        };
        let (old, new) = (of(before)?, of(after)?);
        if old == new {
            return Ok(());
        }
        let mut deltas: BTreeMap<&Name, (Amount, Amount)> = BTreeMap::new();
        for (name, share) in &old.0 {
            let entry = deltas.entry(name).or_default();
            entry.1 = entry.1.checked_add(*share)?;
        }
        for (name, share) in &new.0 {
            let entry = deltas.entry(name).or_default();
            entry.0 = entry.0.checked_add(*share)?;
        }
        let mut next = Vec::new();
        for (name, (add, sub)) in deltas {
            let weight = weights.weight(name).checked_add(add)?;
            let below = StateError::Invariant("vote weights: a weight would go below 0");
            next.push((name, weight.checked_sub(sub).ok_or(below)?));
        }
        let held = |entry: &(Amount, Address)| weights.voter_balances.contains(entry);
        if old.1.as_ref().is_some_and(|entry| !held(entry)) {
            return Err(StateError::Invariant(
                "vote weights: a voter is missing from the balance index",
            ));
        }
        if new.1 != old.1 && new.1.as_ref().is_some_and(held) {
            return Err(StateError::Invariant(
                "vote weights: a voter is already in the balance index",
            ));
        }
        for (name, weight) in next {
            weights.weights.remove(name);
            if weight != Amount::ZERO {
                weights.weights.insert(name.clone(), weight);
            }
        }
        if let Some(entry) = &old.1 {
            weights.voter_balances.remove(entry);
        }
        weights.voter_balances.extend(new.1);
        Ok(())
    }

    /// Votes that stay, change and go, lists the rules refuse (a name twice, out of order, a sum
    /// other than 10,000), balances and weights up to the last unit of 128 bits, and weights that
    /// have drifted from the accounts: the same weights, the same index and the same error.
    #[test]
    fn a_change_of_the_balance_alone_moves_the_weights_like_the_general_form() {
        let mut rng = crate::testkit::Rng::new(0x5_4A2E);
        let mut seen: BTreeMap<String, usize> = BTreeMap::new();
        let vote = |rng: &mut crate::testkit::Rng| -> Vec<VoteEntry> {
            let mut left = 10_000_u16;
            let count = 1 + rng.index(6);
            let mut entries: Vec<VoteEntry> = (0..count)
                .map(|at| {
                    let last = at + 1 == count && !rng.chance(10);
                    let part = if last {
                        left
                    } else {
                        left / 2 + rng.index(3) as u16
                    };
                    left = left.saturating_sub(part);
                    let first = if rng.chance(5) { 0 } else { at as u8 };
                    VoteEntry {
                        validator: Name::from_bytes(&[b'a' + first]).expect("a letter"),
                        basis_points: part,
                    }
                })
                .collect();
            if rng.chance(5) {
                entries.reverse();
            }
            entries
        };
        let balance = |rng: &mut crate::testkit::Rng| match rng.index(6) {
            0 => 0,
            1 => 1 + rng.index(20) as u128,
            2 => u128::MAX - rng.index(3) as u128,
            3 => u128::MAX / 10_000 + rng.index(3) as u128,
            _ => u128::from(rng.below(1 << 60)) * 1_000_003,
        };
        for _ in 0..60_000 {
            let kept = (!rng.chance(10)).then(|| vote(&mut rng));
            let other = if rng.chance(70) {
                kept.clone()
            } else {
                Some(vote(&mut rng))
            };
            let before = voter(1, balance(&mut rng), kept);
            let after = voter(1, balance(&mut rng), other);
            let before = (!rng.chance(5)).then_some(before);
            let after = (!rng.chance(5)).then_some(after);
            // The weights of the account alone or of others too, now and then drifted.
            let mut weights = VoteWeights::new();
            if !rng.chance(3) {
                let _ = changed_in_full(&mut weights, None, before.as_ref());
            }
            let around = voter(2, balance(&mut rng), Some(vote(&mut rng)));
            if rng.chance(60) {
                let _ = changed_in_full(&mut weights, None, Some(&around));
            }
            if rng.chance(5) {
                weights.weights.pop_first();
            }
            if rng.chance(3) {
                weights.voter_balances.clear();
            }
            let mut full = weights.clone();
            let expected = changed_in_full(&mut full, before.as_ref(), after.as_ref());
            let result = weights.account_changed(before.as_ref(), after.as_ref());
            assert_eq!(result, expected, "{before:?} to {after:?}");
            assert_eq!(weights, full, "{before:?} to {after:?}");
            *seen.entry(format!("{result:?}")).or_default() += 1;
        }
        // Every way out was taken: done, over 128 bits, below 0, missing from the index.
        for way in [
            "Ok",
            "Overflow",
            "below 0",
            "missing from the balance index",
        ] {
            let times: usize = (seen.iter())
                .filter(|(text, _)| text.contains(way))
                .map(|(_, times)| times)
                .sum();
            assert!(times > 100, "{way}: {seen:?}");
        }
    }

    #[test]
    fn a_split_with_a_remainder_gives_the_leftover_to_the_first_entry() {
        // votes.md, section 5: 100,000,001 over the 20-entry vote.
        let shares = split_shares(Amount::new(100_000_001), &minimum_vote()).unwrap();
        let shares = units(&shares);
        assert_eq!(shares.first(), Some(&5_000_001));
        assert!(shares.iter().skip(1).all(|share| *share == 5_000_000));
        assert_eq!(shares.iter().sum::<u128>(), 100_000_001);
    }

    #[test]
    fn a_split_over_53_validators_matches_the_worked_example() {
        // votes.md, section 5: a balance of 1,000,000,007 over 36 × 189 and 17 × 188.
        let shares = units(&split_shares(Amount::new(1_000_000_007), &full_vote()).unwrap());
        assert_eq!(shares.len(), 53);
        assert!(shares.iter().take(7).all(|share| *share == 18_900_001));
        assert!(shares.iter().skip(7).take(29).all(|s| *s == 18_900_000));
        assert!(shares.iter().skip(36).all(|share| *share == 18_800_000));
        assert_eq!(shares.iter().sum::<u128>(), 1_000_000_007);
    }

    #[test]
    fn a_split_of_the_largest_balance_does_not_overflow() {
        let shares = split_shares(Amount::MAX, &full_vote()).unwrap();
        let total = shares
            .iter()
            .fold(Amount::ZERO, |sum, share| sum.checked_add(*share).unwrap());
        assert_eq!(total, Amount::MAX, "the shares sum to the balance exactly");
    }

    #[test]
    fn a_split_that_is_not_a_whole_vote_is_an_invariant_error() {
        let mut vote = minimum_vote();
        for entry in &mut vote {
            entry.basis_points = 1;
        }
        // 20 basis points in all: the leftover of 10,000 units is far above 20.
        assert!(matches!(
            split_shares(Amount::new(10_000), &vote),
            Err(StateError::Invariant(_))
        ));
        // More than 10,000 basis points: the shares exceed the balance.
        for entry in &mut vote {
            entry.basis_points = 1_000;
        }
        assert!(matches!(
            split_shares(Amount::new(10_000), &vote),
            Err(StateError::Invariant(_))
        ));
    }

    #[test]
    fn the_threshold_matches_the_worked_examples() {
        let ten_pow_26 = Amount::new(10u128.pow(26));
        assert_eq!(
            supply_threshold(ten_pow_26, 500).unwrap(),
            Amount::new(5 * 10u128.pow(24))
        );
        assert_eq!(
            supply_threshold(Amount::new(10u128.pow(26) - 1), 500).unwrap(),
            Amount::new(5 * 10u128.pow(24) - 1)
        );
        // 5 % of the largest supply: the product is wider than 128 bits.
        assert_eq!(
            supply_threshold(Amount::MAX, 500).unwrap(),
            Amount::new(u128::MAX / 20)
        );
    }

    #[test]
    fn rebuild_equals_the_pure_function_below_the_threshold() {
        let accounts = [
            voter(1, 1_000_000_007, Some(full_vote())),
            voter(2, 5_000, Some(minimum_vote())),
            voter(3, 77, None),
        ];
        let supply = Amount::new(10u128.pow(26));
        let incremental = VoteWeights::rebuild(accounts.iter()).unwrap();
        let at_snapshot = incremental
            .at_snapshot_with(
                supply,
                &rules(),
                |a| accounts.iter().find(|x| x.address() == a),
                |_| false,
                [],
            )
            .unwrap();
        let pure = weights_from_accounts(accounts.iter(), |_| false, supply, &rules()).unwrap();
        assert_eq!(at_snapshot, pure);
        assert!(incremental.weight(&name("a")) > Amount::ZERO);
        assert_eq!(incremental.weight(&name("zz")), Amount::ZERO);
    }

    #[test]
    fn a_voter_above_the_threshold_carries_no_weight_at_the_snapshot_only() {
        let big = voter(1, 600, Some(minimum_vote()));
        let small = voter(2, 400, Some(minimum_vote()));
        let accounts = [big, small];
        let incremental = VoteWeights::rebuild(accounts.iter()).unwrap();
        // S = 10,000: the threshold is 500; 600 exceeds it, 400 does not.
        let supply = Amount::new(10_000);
        assert_eq!(incremental.voters_above(Amount::new(500)), vec![address(1)]);
        let weights = incremental
            .at_snapshot_with(
                supply,
                &rules(),
                |a| accounts.iter().find(|x| x.address() == a),
                |_| false,
                [],
            )
            .unwrap();
        assert_eq!(weights.get(&name("a")), Some(&Amount::new(20)));
        // The incremental weight still holds the large voter's share: the account's vote and
        // balance are untouched, and it counts again once the threshold allows.
        assert_eq!(incremental.weight(&name("a")), Amount::new(50));
        // A balance exactly equal to the threshold counts.
        let exact = voter(3, 500, Some(minimum_vote()));
        let only = VoteWeights::rebuild([&exact]).unwrap();
        let weights = only
            .at_snapshot_with(supply, &rules(), |_| Some(&exact), |_| false, [])
            .unwrap();
        assert_eq!(weights.get(&name("a")), Some(&Amount::new(25)));
    }

    #[test]
    fn a_validator_account_carries_no_weight_at_the_snapshot() {
        let supply = Amount::new(10_000);
        // Below the threshold: the incremental weights keep the account, the snapshot and the
        // pure function leave it out.
        let account = voter(1, 400, Some(minimum_vote()));
        let weights = VoteWeights::rebuild([&account]).unwrap();
        assert_eq!(weights.weight(&name("a")), Amount::new(20));
        let snapshot = weights
            .at_snapshot_with(
                supply,
                &rules(),
                |_| Some(&account),
                |a| *a == address(1),
                [address(1)],
            )
            .unwrap();
        assert!(snapshot.is_empty());
        assert_eq!(
            weights_from_accounts([&account], |_| true, supply, &rules()).unwrap(),
            BTreeMap::new()
        );
        // Above the threshold as well: the account is taken out once, not twice.
        let big = voter(1, 9_000, Some(minimum_vote()));
        let weights = VoteWeights::rebuild([&big]).unwrap();
        let snapshot = weights
            .at_snapshot_with(
                supply,
                &rules(),
                |_| Some(&big),
                |a| *a == address(1),
                [address(1)],
            )
            .unwrap();
        assert!(snapshot.is_empty());
        // A validator that holds no vote costs nothing, and an account that is no longer a
        // validator account (permanently resigned) counts.
        let weights = VoteWeights::rebuild([&account]).unwrap();
        let snapshot = weights
            .at_snapshot_with(
                supply,
                &rules(),
                |_| Some(&account),
                |_| false,
                [address(1)],
            )
            .unwrap();
        assert_eq!(snapshot.get(&name("a")), Some(&Amount::new(20)));
    }

    #[test]
    fn a_snapshot_over_drifted_records_is_an_invariant_error() {
        let supply = Amount::new(10_000);
        let account = voter(1, 600, Some(minimum_vote()));
        let weights = VoteWeights::rebuild([&account]).unwrap();
        // The voter above the threshold has no account any more.
        assert!(matches!(
            weights.at_snapshot_with(supply, &rules(), |_| None, |_| false, []),
            Err(StateError::Invariant(_))
        ));
        // The account's balance is not the one the index holds.
        let changed = voter(1, 700, Some(minimum_vote()));
        assert!(matches!(
            weights.at_snapshot_with(supply, &rules(), |_| Some(&changed), |_| false, []),
            Err(StateError::Invariant(_))
        ));
    }

    #[test]
    fn the_index_range_excludes_the_threshold_even_for_the_largest_address() {
        let at = voter(0xff, 500, Some(minimum_vote()));
        let over = voter(0xfe, 501, Some(minimum_vote()));
        let weights = VoteWeights::rebuild([&at, &over]).unwrap();
        assert_eq!(weights.voters_above(Amount::new(500)), vec![address(0xfe)]);
        assert_eq!(weights.voters_above(Amount::new(499)).len(), 2);
        assert!(weights.voters_above(Amount::MAX).is_empty());
    }

    #[test]
    fn a_new_voter_already_in_the_index_is_refused() {
        let account = voter(1, 1_000, Some(minimum_vote()));
        let mut weights = VoteWeights::rebuild([&account]).unwrap();
        let before = weights.clone();
        assert!(matches!(
            weights.account_changed(None, Some(&account)),
            Err(StateError::Invariant(_))
        ));
        assert_eq!(weights, before);
    }

    #[test]
    fn the_incremental_weights_follow_balance_and_vote_changes_and_undo_them() {
        let mut weights = VoteWeights::new();
        let mut account = voter(1, 1_000, Some(minimum_vote()));
        let first = account.clone();
        weights.account_changed(None, Some(&first)).unwrap();
        assert_eq!(weights.weight(&name("a")), Amount::new(50));

        // A credit changes every share.
        account.credit(AssetId::ROOT, Amount::new(1_000)).unwrap();
        let credited = account.clone();
        weights
            .account_changed(Some(&first), Some(&credited))
            .unwrap();
        assert_eq!(weights.weight(&name("a")), Amount::new(100));
        assert_eq!(weights.weight(&name("t")), Amount::new(100));

        // A new vote moves the weight to other names.
        let mut moved = credited.clone();
        let mut other = minimum_vote();
        for entry in &mut other {
            entry.validator = Name::from_bytes(&[entry.validator.as_bytes()[0] + 1]).unwrap();
        }
        moved.set_vote(Some(other));
        weights
            .account_changed(Some(&credited), Some(&moved))
            .unwrap();
        assert_eq!(weights.weight(&name("a")), Amount::ZERO);
        assert_eq!(weights.weight(&name("u")), Amount::new(100));

        // A withdrawal empties the weights and the index.
        let mut withdrawn = moved.clone();
        withdrawn.set_vote(None);
        weights
            .account_changed(Some(&moved), Some(&withdrawn))
            .unwrap();
        assert_eq!(weights, VoteWeights::new());

        // Putting the old images back, in reverse order, restores every step exactly.
        weights
            .account_changed(Some(&withdrawn), Some(&moved))
            .unwrap();
        weights
            .account_changed(Some(&moved), Some(&credited))
            .unwrap();
        weights
            .account_changed(Some(&credited), Some(&first))
            .unwrap();
        let mut once = VoteWeights::new();
        once.account_changed(None, Some(&first)).unwrap();
        assert_eq!(weights, once);
        weights.account_changed(Some(&first), None).unwrap();
        assert_eq!(weights, VoteWeights::new());
    }

    #[test]
    fn a_change_that_cannot_be_made_changes_nothing() {
        let mut weights = VoteWeights::new();
        let account = voter(1, 1_000, Some(minimum_vote()));
        // The account was never added: taking it out finds no weight and no index entry.
        let before = weights.clone();
        assert!(weights.account_changed(Some(&account), None).is_err());
        assert_eq!(weights, before);

        weights.account_changed(None, Some(&account)).unwrap();
        let before = weights.clone();
        let other = voter(2, 5, None);
        assert!(matches!(
            weights.account_changed(Some(&account), Some(&other)),
            Err(StateError::Invariant(_))
        ));
        assert_eq!(weights, before);
    }

    #[test]
    fn check_finds_a_weight_that_drifted() {
        let accounts = [voter(1, 1_000, Some(minimum_vote()))];
        let mut weights = VoteWeights::rebuild(accounts.iter()).unwrap();
        weights.check(accounts.iter()).unwrap();
        weights.weights.insert(name("a"), Amount::new(1));
        assert!(weights.check(accounts.iter()).is_err());
    }

    #[test]
    fn at_most_the_voters_above_the_threshold_are_found_through_the_index() {
        let accounts: Vec<Account> = (1..=30u8)
            .map(|byte| voter(byte, u128::from(byte) * 100, Some(minimum_vote())))
            .collect();
        let weights = VoteWeights::rebuild(accounts.iter()).unwrap();
        let above = weights.voters_above(Amount::new(2_500));
        assert_eq!(above.len(), 5);
        assert!(above.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(weights.voters_above(Amount::new(3_000)), Vec::new());
    }
}
