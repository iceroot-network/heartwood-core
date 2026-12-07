//! The accounts of the state, by address, with the indexes the rules read.
//!
//! Group ID2-A. The repository holds only accounts that exist ([`Account::exists`]); `put` of an
//! account that does not exist removes it, so a credit that created an account and was undone
//! leaves no trace. The indexes are by name (an account holds at most one name, a name has one
//! holder) and by the validator flag. They are derived from the accounts and kept by `put` and
//! `remove` alone, so the undo restores accounts through those two and never an index by itself.
//! Nothing here is hash-ordered: iteration is ascending by address.

use std::collections::{BTreeMap, BTreeSet};

use heartwood_primitives::{Address, Amount, AssetId, Name};

use super::account::Account;
use crate::errors::StateError;

/// The accounts of the state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountRepository {
    accounts: BTreeMap<Address, Account>,
    by_name: BTreeMap<Name, Address>,
    validator_flagged: BTreeSet<Address>,
}

impl AccountRepository {
    /// An empty repository.
    pub fn new() -> AccountRepository {
        AccountRepository::default()
    }

    /// The account of `address`, if it exists.
    pub fn get(&self, address: &Address) -> Option<&Account> {
        self.accounts.get(address)
    }

    /// The number of accounts.
    pub fn len(&self) -> usize {
        self.accounts.len()
    }

    /// Whether there is no account.
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
    }

    /// The accounts, ascending by address.
    pub fn iter(&self) -> impl Iterator<Item = (&Address, &Account)> {
        self.accounts.iter()
    }

    /// The account that holds `name`.
    pub fn holder_of_name(&self, name: &Name) -> Option<&Address> {
        self.by_name.get(name)
    }

    /// The accounts that are, or ever were, validators, ascending by address.
    pub fn validator_accounts(&self) -> impl Iterator<Item = &Address> {
        self.validator_flagged.iter()
    }

    /// Insert `account`, replace the one of its address, or remove it when it does not exist
    /// ([`Account::exists`]); the indexes follow. Returns the account that was replaced or removed.
    /// A name that another account already holds is [`StateError::Invariant`] and nothing changes:
    /// the name rules refuse it before an account is written, and a name that moves is written
    /// from its old holder first.
    pub fn put(&mut self, account: Account) -> Result<Option<Account>, StateError> {
        let address = *account.address();
        if !account.exists() {
            return self.remove(&address);
        }
        if let Some(name) = account.name()
            && self
                .by_name
                .get(name)
                .is_some_and(|holder| *holder != address)
        {
            return Err(StateError::Invariant("a name is held by two accounts"));
        }
        if let Some(old) = self.accounts.get(&address) {
            Self::unindex(&mut self.by_name, &mut self.validator_flagged, old);
        }
        if let Some(name) = account.name() {
            self.by_name.insert(name.clone(), address);
        }
        if account.ever_validator() {
            self.validator_flagged.insert(address);
        }
        Ok(self.accounts.insert(address, account))
    }

    /// Remove the account of `address`, with its index entries. Returns it.
    pub fn remove(&mut self, address: &Address) -> Result<Option<Account>, StateError> {
        let removed = self.accounts.remove(address);
        if let Some(old) = &removed {
            Self::unindex(&mut self.by_name, &mut self.validator_flagged, old);
        }
        Ok(removed)
    }

    /// Change the account of `address` with `change`, which sees a copy (an empty account when
    /// there is none); the copy is written back with [`AccountRepository::put`], so an account that
    /// ends up not existing is removed. When `change` fails or the write is refused nothing has
    /// changed.
    pub fn modify<R>(
        &mut self,
        address: Address,
        change: impl FnOnce(&mut Account) -> Result<R, StateError>,
    ) -> Result<R, StateError> {
        let mut work = self
            .accounts
            .get(&address)
            .cloned()
            .unwrap_or_else(|| Account::empty(address));
        let result = change(&mut work)?;
        self.put(work)?;
        Ok(result)
    }

    /// The sum of the balances of `asset` over all accounts (checked; the conservation rule's
    /// independent accounting is compared with it in tests and when stored records are imported).
    pub fn total_balance(&self, asset: AssetId) -> Result<Amount, StateError> {
        let mut total = Amount::ZERO;
        for account in self.accounts.values() {
            total = total.checked_add(account.balance(asset))?;
        }
        Ok(total)
    }

    /// Check that the indexes agree with the accounts and that every account passes
    /// [`Account::check`], exists and is stored under its own address.
    pub fn check(&self) -> Result<(), StateError> {
        for (address, account) in &self.accounts {
            if account.address() != address {
                return Err(StateError::Invariant(
                    "an account is stored under another address",
                ));
            }
            if !account.exists() {
                return Err(StateError::Invariant(
                    "an account that does not exist is stored",
                ));
            }
            account.check()?;
            if let Some(name) = account.name()
                && self.by_name.get(name) != Some(address)
            {
                return Err(StateError::Invariant("the name index misses a name"));
            }
            if account.ever_validator() && !self.validator_flagged.contains(address) {
                return Err(StateError::Invariant(
                    "the validator index misses an account",
                ));
            }
        }
        let names = self
            .accounts
            .values()
            .filter(|a| a.name().is_some())
            .count();
        let flagged = self
            .accounts
            .values()
            .filter(|a| a.ever_validator())
            .count();
        if names != self.by_name.len() {
            return Err(StateError::Invariant(
                "the name index holds an entry no account has",
            ));
        }
        if flagged != self.validator_flagged.len() {
            return Err(StateError::Invariant(
                "the validator index holds an entry no account has",
            ));
        }
        Ok(())
    }

    /// Drop the index entries of `old`.
    fn unindex(
        by_name: &mut BTreeMap<Name, Address>,
        validator_flagged: &mut BTreeSet<Address>,
        old: &Account,
    ) {
        if let Some(name) = old.name()
            && by_name.get(name) == Some(old.address())
        {
            by_name.remove(name);
        }
        validator_flagged.remove(old.address());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::account::VoteEntry;

    // Reads and writes the tests use that no production code calls.
    impl AccountRepository {
        /// Whether `address` holds an account that is, or ever was, a validator.
        pub fn ever_validator_account(&self, address: &Address) -> bool {
            self.validator_flagged.contains(address)
        }

        /// The number of accounts that are, or ever were, validators.
        pub fn validator_account_count(&self) -> usize {
            self.validator_flagged.len()
        }

        /// Add `amount` of `asset` to the account of `address`, creating the account when it does not
        /// exist. A credit of 0 creates nothing. A balance past 128 bits is
        /// [`StateError::AmountOverflow`] and nothing changes. A balance does not touch the indexes,
        /// so the account is changed in place.
        pub(crate) fn credit(
            &mut self,
            address: Address,
            asset: AssetId,
            amount: Amount,
        ) -> Result<(), StateError> {
            if amount == Amount::ZERO {
                return Ok(());
            }
            self.accounts
                .entry(address)
                .or_insert_with(|| Account::empty(address))
                .credit(asset, amount)
        }

        /// Take `amount` of `asset` from the account of `address`. More than the account holds, or any
        /// amount from an account that does not exist, is [`StateError::InsufficientBalance`] and
        /// nothing changes. A debit of 0 changes nothing. An account left with nothing is removed.
        pub(crate) fn debit(
            &mut self,
            address: Address,
            asset: AssetId,
            amount: Amount,
        ) -> Result<(), StateError> {
            if amount == Amount::ZERO {
                return Ok(());
            }
            let account = self
                .accounts
                .get_mut(&address)
                .ok_or(StateError::InsufficientBalance { asset })?;
            account.debit(asset, amount)?;
            if !account.exists() {
                self.remove(&address)?;
            }
            Ok(())
        }

        /// Put back the before-images of an undo: for each address, the account it held (`Some`) or
        /// nothing (`None`). Every touched address is cleared first and the images are written second,
        /// so a name that moved between two touched accounts never has two holders in between, which
        /// writing the images one by one in address order would allow. An image stored under another
        /// address than its own, or an image set that would give a name two holders, is
        /// [`StateError::Invariant`] and leaves the repository as it was.
        pub(crate) fn restore_images<'a>(
            &mut self,
            images: impl IntoIterator<Item = (&'a Address, &'a Option<Account>)> + Clone,
        ) -> Result<(), StateError> {
            if images
                .clone()
                .into_iter()
                .any(|(address, image)| image.as_ref().is_some_and(|a| a.address() != address))
            {
                return Err(StateError::Invariant(
                    "an image is stored under another address",
                ));
            }
            let mut current = Vec::new();
            for (address, _) in images.clone() {
                current.extend(self.remove(address)?);
            }
            let mut written = Vec::new();
            for (address, image) in images {
                if let Some(account) = image {
                    if let Err(error) = self.put(account.clone()) {
                        for address in written {
                            self.remove(&address)?;
                        }
                        for account in current {
                            self.put(account)?;
                        }
                        return Err(error);
                    }
                    written.push(*address);
                }
            }
            Ok(())
        }
    }

    fn address(byte: u8) -> Address {
        Address::from_bytes([byte; 32])
    }

    fn name(text: &str) -> Name {
        Name::new(text).unwrap()
    }

    fn with_name(byte: u8, text: &str) -> Account {
        let mut account = Account::empty(address(byte));
        account.set_name(Some(name(text)));
        account
    }

    #[test]
    fn a_credit_creates_the_account_and_a_debit_to_zero_removes_it() {
        let mut repository = AccountRepository::new();
        repository
            .credit(address(1), AssetId::ROOT, Amount::new(7))
            .unwrap();
        assert_eq!(repository.len(), 1);
        repository
            .debit(address(1), AssetId::ROOT, Amount::new(7))
            .unwrap();
        assert!(repository.is_empty(), "an account with nothing is absent");
        repository.check().unwrap();
        assert_eq!(repository, AccountRepository::new());
    }

    #[test]
    fn a_credit_of_zero_creates_nothing_and_a_debit_of_zero_changes_nothing() {
        let mut repository = AccountRepository::new();
        repository
            .credit(address(1), AssetId::ROOT, Amount::ZERO)
            .unwrap();
        repository
            .debit(address(2), AssetId::ROOT, Amount::ZERO)
            .unwrap();
        assert!(repository.is_empty());
    }

    #[test]
    fn a_refused_debit_or_credit_changes_nothing() {
        let mut repository = AccountRepository::new();
        let other = AssetId::from_bytes([9; 32]);
        assert_eq!(
            repository.debit(address(1), AssetId::ROOT, Amount::new(1)),
            Err(StateError::InsufficientBalance {
                asset: AssetId::ROOT
            }),
            "an account that does not exist holds nothing"
        );
        assert!(repository.is_empty());

        repository
            .credit(address(1), AssetId::ROOT, Amount::MAX)
            .unwrap();
        let before = repository.clone();
        assert_eq!(
            repository.credit(address(1), AssetId::ROOT, Amount::new(1)),
            Err(StateError::AmountOverflow)
        );
        assert_eq!(
            repository.debit(address(1), other, Amount::new(1)),
            Err(StateError::InsufficientBalance { asset: other })
        );
        assert_eq!(repository, before);
    }

    #[test]
    fn balances_are_kept_per_asset_and_summed_per_asset() {
        let mut repository = AccountRepository::new();
        let other = AssetId::from_bytes([9; 32]);
        repository
            .credit(address(1), AssetId::ROOT, Amount::new(10))
            .unwrap();
        repository
            .credit(address(2), AssetId::ROOT, Amount::new(5))
            .unwrap();
        repository
            .credit(address(2), other, Amount::new(3))
            .unwrap();
        assert_eq!(
            repository.total_balance(AssetId::ROOT).unwrap(),
            Amount::new(15)
        );
        assert_eq!(repository.total_balance(other).unwrap(), Amount::new(3));
        assert_eq!(
            repository
                .get(&address(2))
                .unwrap()
                .balances()
                .map(|(asset, _)| *asset)
                .collect::<Vec<_>>(),
            vec![AssetId::ROOT, other],
            "ROOT, the zero id, comes first"
        );
        repository
            .credit(address(3), AssetId::ROOT, Amount::MAX)
            .unwrap();
        assert_eq!(
            repository.total_balance(AssetId::ROOT),
            Err(StateError::AmountOverflow),
            "the sum is checked"
        );
    }

    #[test]
    fn the_name_index_follows_put_and_remove() {
        let mut repository = AccountRepository::new();
        assert_eq!(repository.put(with_name(1, "alice")).unwrap(), None);
        assert_eq!(repository.holder_of_name(&name("alice")), Some(&address(1)));

        // Renaming the account frees the old name.
        let replaced = repository.put(with_name(1, "bob")).unwrap().unwrap();
        assert_eq!(replaced.name(), Some(&name("alice")));
        assert_eq!(repository.holder_of_name(&name("alice")), None);
        assert_eq!(repository.holder_of_name(&name("bob")), Some(&address(1)));

        let removed = repository.remove(&address(1)).unwrap().unwrap();
        assert_eq!(removed.name(), Some(&name("bob")));
        assert!(repository.is_empty());
        assert_eq!(repository.holder_of_name(&name("bob")), None);
        assert_eq!(repository.remove(&address(1)).unwrap(), None);
        repository.check().unwrap();
    }

    #[test]
    fn a_name_that_another_account_holds_is_refused_and_nothing_changes() {
        let mut repository = AccountRepository::new();
        repository.put(with_name(1, "alice")).unwrap();
        let before = repository.clone();
        assert!(matches!(
            repository.put(with_name(2, "alice")),
            Err(StateError::Invariant(_))
        ));
        assert_eq!(repository, before);
        // `modify` leaves the account as it was when the write is refused.
        let result = repository.modify(address(2), |account| {
            account.set_name(Some(name("alice")));
            Ok(())
        });
        assert!(matches!(result, Err(StateError::Invariant(_))));
        assert_eq!(repository, before);
    }

    #[test]
    fn a_name_moves_when_the_old_holder_is_written_first() {
        let mut repository = AccountRepository::new();
        repository.put(with_name(1, "alice")).unwrap();
        let mut old_holder = repository.get(&address(1)).unwrap().clone();
        old_holder.set_name(None);
        old_holder.set_nonce(1);
        repository.put(old_holder).unwrap();
        repository.put(with_name(2, "alice")).unwrap();
        assert_eq!(repository.holder_of_name(&name("alice")), Some(&address(2)));
        repository.check().unwrap();
    }

    #[test]
    fn restoring_images_puts_back_a_name_that_moved_between_two_accounts() {
        let mut repository = AccountRepository::new();
        repository.put(with_name(2, "alice")).unwrap();
        let saved = repository.clone();
        let images: BTreeMap<_, _> = [address(1), address(2)]
            .into_iter()
            .map(|who| (who, repository.get(&who).cloned()))
            .collect();
        // The name moves from the higher address to the lower one.
        let mut old_holder = repository.get(&address(2)).unwrap().clone();
        old_holder.set_name(None);
        old_holder.set_nonce(1);
        repository.put(old_holder).unwrap();
        repository.put(with_name(1, "alice")).unwrap();
        // Written one by one in address order, the first image would meet the second holder.
        assert!(
            images
                .iter()
                .try_for_each(|(_, image)| match image {
                    Some(account) => repository.clone().put(account.clone()).map(|_| ()),
                    None => Ok(()),
                })
                .is_err()
        );
        repository.restore_images(&images).unwrap();
        assert_eq!(repository, saved);
    }

    #[test]
    fn a_refused_restore_leaves_the_repository_as_it_was() {
        let mut repository = AccountRepository::new();
        repository.put(with_name(3, "carol")).unwrap();
        repository
            .credit(address(4), AssetId::ROOT, Amount::new(8))
            .unwrap();
        let before = repository.clone();

        // Two images that both hold one name: the second write is refused.
        let images: BTreeMap<_, _> = [
            (address(1), Some(with_name(1, "alice"))),
            (address(2), Some(with_name(2, "alice"))),
            (address(3), None),
        ]
        .into_iter()
        .collect();
        assert!(matches!(
            repository.restore_images(&images),
            Err(StateError::Invariant(_))
        ));
        assert_eq!(repository, before);

        // An image under another address than its own.
        let misplaced: BTreeMap<_, _> = [(address(7), Some(with_name(8, "dave")))]
            .into_iter()
            .collect();
        assert!(matches!(
            repository.restore_images(&misplaced),
            Err(StateError::Invariant(_))
        ));
        assert_eq!(repository, before);
        repository.check().unwrap();
    }

    #[test]
    fn modify_returns_the_closure_result_and_leaves_no_trace_on_failure() {
        let mut repository = AccountRepository::new();
        let nonce = repository
            .modify(address(4), |account| {
                account.set_nonce(3);
                Ok(account.nonce())
            })
            .unwrap();
        assert_eq!(nonce, 3);
        let before = repository.clone();
        let failed: Result<(), _> = repository.modify(address(4), |account| {
            account.set_nonce(9);
            Err(StateError::Invariant("a closure that fails"))
        });
        assert!(failed.is_err());
        assert_eq!(repository, before);
        // A closure that leaves nothing in an account that was absent leaves it absent.
        repository.modify(address(5), |_| Ok(())).unwrap();
        assert!(repository.get(&address(5)).is_none());
        repository
            .modify(address(4), |account| {
                account.set_nonce(0);
                Ok(())
            })
            .unwrap();
        assert!(repository.is_empty());
    }

    #[test]
    fn the_validator_index_holds_the_flagged_accounts_ascending() {
        let mut repository = AccountRepository::new();
        for byte in [9u8, 3, 6] {
            let mut account = Account::empty(address(byte));
            account.mark_validator();
            repository.put(account).unwrap();
        }
        repository.put(with_name(1, "plain")).unwrap();
        let flagged: Vec<_> = repository.validator_accounts().copied().collect();
        assert_eq!(flagged, vec![address(3), address(6), address(9)]);
        assert!(repository.ever_validator_account(&address(6)));
        assert!(!repository.ever_validator_account(&address(1)));
        assert_eq!(repository.validator_account_count(), 3);
        repository.remove(&address(6)).unwrap();
        assert!(!repository.ever_validator_account(&address(6)));
        repository.check().unwrap();
        let order: Vec<_> = repository.iter().map(|(a, _)| *a).collect();
        assert!(order.windows(2).all(|pair| pair[0] < pair[1]));
    }

    #[test]
    fn a_vote_makes_an_account_exist_and_an_empty_vote_does_not() {
        let mut repository = AccountRepository::new();
        let mut account = Account::empty(address(8));
        account.set_vote(Some(vec![VoteEntry {
            validator: name("validatoraa"),
            basis_points: 100,
        }]));
        repository.put(account.clone()).unwrap();
        assert_eq!(repository.len(), 1);
        account.set_vote(Some(Vec::new()));
        assert!(account.vote().is_none(), "a vote with no entry is no vote");
        repository.put(account).unwrap();
        assert!(repository.is_empty());
    }

    #[test]
    fn check_reports_an_index_that_drifted() {
        let mut repository = AccountRepository::new();
        repository.put(with_name(1, "alice")).unwrap();
        repository.check().unwrap();

        let mut extra_name = repository.clone();
        extra_name.by_name.insert(name("ghost"), address(7));
        assert!(extra_name.check().is_err());

        let mut missing_name = repository.clone();
        missing_name.by_name.clear();
        assert!(missing_name.check().is_err());

        let mut wrong_holder = repository.clone();
        wrong_holder.by_name.insert(name("alice"), address(2));
        assert!(wrong_holder.check().is_err());

        let mut extra_flag = repository.clone();
        extra_flag.validator_flagged.insert(address(1));
        assert!(extra_flag.check().is_err());

        let mut missing_flag = AccountRepository::new();
        let mut validator = Account::empty(address(2));
        validator.mark_validator();
        missing_flag.put(validator).unwrap();
        missing_flag.validator_flagged.clear();
        assert!(missing_flag.check().is_err());

        let mut empty_stored = repository.clone();
        empty_stored
            .accounts
            .insert(address(3), Account::empty(address(3)));
        assert!(empty_stored.check().is_err());

        let mut misplaced = repository.clone();
        let account = misplaced.accounts.remove(&address(1)).unwrap();
        misplaced.accounts.insert(address(5), account);
        assert!(misplaced.check().is_err());
    }

    // ---- P-ID12 at the level of the records: credits, debits and their undo ---------------------

    /// A small deterministic generator (xorshift64*), so the property needs no extra dependency.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }

        fn below(&mut self, bound: u64) -> u64 {
            self.next().checked_rem(bound).unwrap_or(0)
        }
    }

    const NAMES: [&str; 5] = ["alice", "bob", "carol", "dave", "erin"];

    fn amount(rng: &mut Rng) -> Amount {
        match rng.below(6) {
            0 => Amount::ZERO,
            1 => Amount::MAX,
            2 => Amount::new(u128::MAX.saturating_sub(u128::from(rng.below(4)))),
            _ => Amount::new(u128::from(rng.below(1000))),
        }
    }

    /// One random change, as the ledger would make it. Refusals are part of the sequence.
    fn step(repository: &mut AccountRepository, rng: &mut Rng) {
        let who = address(u8::try_from(rng.below(6)).unwrap());
        let asset = AssetId::from_bytes([u8::try_from(rng.below(3)).unwrap(); 32]);
        match rng.below(8) {
            0 | 1 => {
                let _ = repository.credit(who, asset, amount(rng));
            }
            2 | 3 => {
                let _ = repository.debit(who, asset, amount(rng));
            }
            4 => {
                let text = NAMES[usize::try_from(rng.below(5)).unwrap()];
                let _ = repository.modify(who, |account| {
                    account.set_name(Some(name(text)));
                    Ok(())
                });
            }
            5 => {
                let _ = repository.modify(who, |account| {
                    account.set_name(None);
                    account.set_nonce(rng.below(2));
                    Ok(())
                });
            }
            6 => {
                let _ = repository.modify(who, |account| {
                    account.mark_validator();
                    Ok(())
                });
            }
            _ => {
                let entry = VoteEntry {
                    validator: name(NAMES[usize::try_from(rng.below(5)).unwrap()]),
                    basis_points: 10_000,
                };
                let withdraw = rng.below(2) == 0;
                let _ = repository.modify(who, |account| {
                    account.set_vote((!withdraw).then(|| vec![entry]));
                    Ok(())
                });
            }
        }
    }

    #[test]
    fn credits_debits_and_their_undo_restore_the_exact_records() {
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        for _ in 0..2000 {
            let mut repository = AccountRepository::new();
            // A prefix that the undo must not touch.
            for _ in 0..rng.below(12) {
                step(&mut repository, &mut rng);
            }
            let saved = repository.clone();
            let mut images = BTreeMap::new();
            for _ in 0..(1 + rng.below(30)) {
                // Keep the image of every account the next step might touch, once.
                for byte in 0..6u8 {
                    let who = address(byte);
                    images
                        .entry(who)
                        .or_insert_with(|| repository.get(&who).cloned());
                }
                step(&mut repository, &mut rng);
                repository.check().unwrap();
                // Every stored balance is above 0 and no sum of one asset is wrapped.
                for asset in 0..3u8 {
                    let asset = AssetId::from_bytes([asset; 32]);
                    let total: Option<u128> = repository.iter().try_fold(0u128, |sum, (_, a)| {
                        sum.checked_add(a.balance(asset).units())
                    });
                    match repository.total_balance(asset) {
                        Ok(sum) => assert_eq!(Some(sum.units()), total),
                        Err(error) => {
                            assert_eq!(error, StateError::AmountOverflow);
                            assert_eq!(total, None);
                        }
                    }
                }
            }
            repository.restore_images(&images).unwrap();
            repository.check().unwrap();
            assert_eq!(repository, saved, "the undo restores records and indexes");
        }
    }

    #[test]
    fn the_indexes_equal_those_of_a_repository_rebuilt_from_the_accounts() {
        let mut rng = Rng(0xD1B5_4A32_D192_ED03);
        for _ in 0..2000 {
            let mut repository = AccountRepository::new();
            for _ in 0..(1 + rng.below(40)) {
                step(&mut repository, &mut rng);
            }
            let mut rebuilt = AccountRepository::new();
            for (_, account) in repository.iter() {
                rebuilt.put(account.clone()).unwrap();
            }
            assert_eq!(rebuilt, repository);
        }
    }
}
