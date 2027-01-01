//! The record of one account (`docs/spec/state.md`, Records and Account).
//!
//! Balances change only through `Account::credit` and `Account::debit`, which are checked
//! `u128` arithmetic and visible inside this crate only: the rules change balances through the
//! ledger's `credit` and `debit`, which also keep the `hosted` counter that the conservation rule
//! compares and the vote weights, so no handler can move a balance past them. An account
//! exists when it has a balance above 0, a nonce above 0, a key, a name, a vote or the validator
//! flag ([`Account::exists`]); an account with none of them is absent from the state.

use std::collections::BTreeMap;
use std::sync::Arc;

use heartwood_crypto::transactions::Authentication;
use heartwood_primitives::{Address, Amount, AnyPublicKey, AssetId, KeyId, Name};

use crate::errors::StateError;

/// One entry of a vote: the validator's name and the basis points of the voter's weight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoteEntry {
    /// The validator voted for, by name.
    pub validator: Name,
    /// The share of the voter's weight, 1 to the milestone's limit.
    pub basis_points: u16,
}

/// What an account's witness has to satisfy (`state.md`, Authentication record).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum AuthRecord {
    /// No key on record: the account has only received so far.
    #[default]
    None,
    /// The account key: member 0 signs.
    Key(AnyPublicKey),
    /// The account key and a second key: members 0 and 1 sign, both.
    KeyAndSecond {
        /// The account key.
        account: AnyPublicKey,
        /// The second key.
        second: AnyPublicKey,
    },
    /// A multisig account: at least `threshold` of the members sign; member `i` is index `i`.
    Multisig {
        /// The number of members that must sign.
        threshold: u8,
        /// The member keys, in body order.
        members: Vec<AnyPublicKey>,
    },
}

impl AuthRecord {
    /// Whether the account has no key on record.
    pub fn is_none(&self) -> bool {
        matches!(self, AuthRecord::None)
    }

    /// Whether the account is a multisig account.
    pub fn is_multisig(&self) -> bool {
        matches!(self, AuthRecord::Multisig { .. })
    }

    /// The account key, if the record has one (a multisig account has none).
    pub fn account_key(&self) -> Option<&AnyPublicKey> {
        match self {
            AuthRecord::Key(key) | AuthRecord::KeyAndSecond { account: key, .. } => Some(key),
            AuthRecord::None | AuthRecord::Multisig { .. } => None,
        }
    }

    /// The second key, if the record has one.
    pub fn second_key(&self) -> Option<&AnyPublicKey> {
        match self {
            AuthRecord::KeyAndSecond { second, .. } => Some(second),
            _ => None,
        }
    }

    /// The key ids of the record, in the order of the digest's `auth` field.
    pub fn key_ids(&self) -> Vec<KeyId> {
        match self {
            AuthRecord::None => Vec::new(),
            AuthRecord::Key(key) => vec![key.key_id()],
            AuthRecord::KeyAndSecond { account, second } => {
                vec![account.key_id(), second.key_id()]
            }
            AuthRecord::Multisig { members, .. } => {
                members.iter().map(AnyPublicKey::key_id).collect()
            }
        }
    }

    /// The record as the codec's witness check reads it; `None` when there is no key on record.
    pub fn authentication(&self) -> Option<Authentication> {
        match self {
            AuthRecord::None => None,
            AuthRecord::Key(key) => Some(Authentication::Key(key.clone())),
            AuthRecord::KeyAndSecond { account, second } => Some(Authentication::KeyAndSecond {
                account: account.clone(),
                second: second.clone(),
            }),
            AuthRecord::Multisig { threshold, members } => Some(Authentication::Multisig {
                threshold: *threshold,
                members: members.clone(),
            }),
        }
    }
}

/// An account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    address: Address,
    nonce: u64,
    balances: BTreeMap<AssetId, Amount>,
    auth: Arc<AuthRecord>,
    name: Option<Name>,
    vote: Option<Arc<[VoteEntry]>>,
    ever_validator: bool,
}

impl Account {
    /// An account of `address` with nothing in it (it does not exist in the state until a field
    /// is set).
    pub fn empty(address: Address) -> Account {
        Account {
            address,
            nonce: 0,
            balances: BTreeMap::new(),
            auth: Arc::new(AuthRecord::None),
            name: None,
            vote: None,
            ever_validator: false,
        }
    }

    /// The account's address.
    pub fn address(&self) -> &Address {
        &self.address
    }

    /// The number of transactions the account has sent.
    pub fn nonce(&self) -> u64 {
        self.nonce
    }

    /// Set the nonce.
    pub fn set_nonce(&mut self, nonce: u64) {
        self.nonce = nonce;
    }

    /// The balance of `asset`; 0 when the account holds none.
    pub fn balance(&self, asset: AssetId) -> Amount {
        self.balances.get(&asset).copied().unwrap_or(Amount::ZERO)
    }

    /// The balances above 0, ascending by asset id (ROOT, the zero id, first).
    pub fn balances(&self) -> impl Iterator<Item = (&AssetId, &Amount)> {
        self.balances.iter()
    }

    /// Add `amount` to the balance of `asset`; a sum past 128 bits is [`StateError::AmountOverflow`]
    /// and leaves the account unchanged.
    pub(crate) fn credit(&mut self, asset: AssetId, amount: Amount) -> Result<(), StateError> {
        let sum = self.balance(asset).checked_add(amount)?;
        self.set_balance(asset, sum);
        Ok(())
    }

    /// Take `amount` from the balance of `asset`; more than the balance is
    /// [`StateError::InsufficientBalance`] and leaves the account unchanged.
    pub(crate) fn debit(&mut self, asset: AssetId, amount: Amount) -> Result<(), StateError> {
        let rest = self
            .balance(asset)
            .checked_sub(amount)
            .ok_or(StateError::InsufficientBalance { asset })?;
        self.set_balance(asset, rest);
        Ok(())
    }

    /// A balance of 0 is not stored.
    fn set_balance(&mut self, asset: AssetId, balance: Amount) {
        if balance == Amount::ZERO {
            self.balances.remove(&asset);
        } else {
            self.balances.insert(asset, balance);
        }
    }

    /// The authentication record.
    pub fn auth(&self) -> &AuthRecord {
        &self.auth
    }

    /// Replace the authentication record. The record is shared between clones of the account (the
    /// undo's before-images and the journal), so a clone does not copy the keys.
    pub fn set_auth(&mut self, auth: AuthRecord) {
        self.auth = Arc::new(auth);
    }

    /// The name the account holds.
    pub fn name(&self) -> Option<&Name> {
        self.name.as_ref()
    }

    /// Set or clear the name. The repository keeps its name index in step (`put`).
    pub fn set_name(&mut self, name: Option<Name>) {
        self.name = name;
    }

    /// The vote, entries in bytewise order of the validators' names.
    pub fn vote(&self) -> Option<&[VoteEntry]> {
        self.vote.as_deref()
    }

    /// Replace the vote; `None` removes it. A list with no entry is a withdrawal too: the
    /// reference model stores `None` for it, and an account has a vote or it has not.
    pub fn set_vote(&mut self, vote: Option<Vec<VoteEntry>>) {
        self.vote = vote.filter(|entries| !entries.is_empty()).map(Arc::from);
    }

    /// Whether the account is, or ever was, a validator.
    pub fn ever_validator(&self) -> bool {
        self.ever_validator
    }

    /// Set the validator flag. It never returns to false, so there is no way to clear it.
    pub fn mark_validator(&mut self) {
        self.ever_validator = true;
    }

    /// Whether the account exists in the state: a balance above 0, a nonce above 0, a key, a name,
    /// a vote or the validator flag.
    pub fn exists(&self) -> bool {
        !self.balances.is_empty()
            || self.nonce > 0
            || !self.auth.is_none()
            || self.name.is_some()
            || self.vote.is_some()
            || self.ever_validator
    }

    /// Check the account's own invariants: the vote is in bytewise order of the names without a
    /// repeat and every share is at least 1 basis point (the upper limit is the milestone's), a
    /// multisig record has at least 2 distinct members and a threshold from 1 to their number, and
    /// no stored balance is 0. Used by the records' import and by tests.
    pub fn check(&self) -> Result<(), StateError> {
        if self
            .balances
            .values()
            .any(|balance| *balance == Amount::ZERO)
        {
            return Err(StateError::Invariant("a stored balance is 0"));
        }
        if let Some(vote) = &self.vote {
            let ordered = vote
                .iter()
                .zip(vote.iter().skip(1))
                .all(|(a, b)| a.validator < b.validator);
            if vote.is_empty() || !ordered {
                return Err(StateError::Invariant("the vote is empty or out of order"));
            }
            if vote.iter().any(|entry| entry.basis_points == 0) {
                return Err(StateError::Invariant("a vote share is 0"));
            }
        }
        if let AuthRecord::Multisig { threshold, members } = &*self.auth {
            let mut ids = self.auth.key_ids();
            ids.sort();
            ids.dedup();
            let threshold = usize::from(*threshold);
            if members.len() < 2 || ids.len() != members.len() {
                return Err(StateError::Invariant(
                    "a multisig record needs 2 or more distinct members",
                ));
            }
            if threshold == 0 || threshold > members.len() {
                return Err(StateError::Invariant(
                    "the multisig threshold is outside 1 to the member count",
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use heartwood_primitives::SchemeId;

    fn address(byte: u8) -> Address {
        Address::from_bytes([byte; 32])
    }

    #[test]
    fn an_account_credits_and_debits_in_checked_u128() {
        let mut account = Account::empty(address(1));
        assert!(!account.exists());
        account.credit(AssetId::ROOT, Amount::new(5)).unwrap();
        assert!(account.exists());
        assert_eq!(account.balance(AssetId::ROOT), Amount::new(5));
        account.debit(AssetId::ROOT, Amount::new(5)).unwrap();
        assert_eq!(
            account.balances().count(),
            0,
            "a balance of 0 is not stored"
        );
        assert!(!account.exists());

        account.credit(AssetId::ROOT, Amount::MAX).unwrap();
        let before = account.clone();
        assert_eq!(
            account.credit(AssetId::ROOT, Amount::new(1)),
            Err(StateError::AmountOverflow)
        );
        assert_eq!(account, before, "a refused credit changes nothing");
        let other = AssetId::from_bytes([9; 32]);
        assert_eq!(
            account.debit(other, Amount::new(1)),
            Err(StateError::InsufficientBalance { asset: other })
        );
    }

    fn name(text: &str) -> Name {
        Name::new(text).unwrap()
    }

    /// A key of the right size and a distinct id per `tag`; nobody holds a secret key for it.
    fn key(tag: u8) -> AnyPublicKey {
        AnyPublicKey::from_bytes(SchemeId::MlDsa65, &[tag; 1952]).unwrap()
    }

    #[test]
    fn a_credit_or_debit_of_zero_changes_nothing() {
        let mut account = Account::empty(address(1));
        account.credit(AssetId::ROOT, Amount::ZERO).unwrap();
        assert!(!account.exists() && account.balances().count() == 0);
        account.debit(AssetId::ROOT, Amount::ZERO).unwrap();
        assert!(!account.exists());
        account.credit(AssetId::ROOT, Amount::new(4)).unwrap();
        account.debit(AssetId::ROOT, Amount::ZERO).unwrap();
        assert_eq!(account.balance(AssetId::ROOT), Amount::new(4));
    }

    #[test]
    fn balances_of_different_assets_are_independent_and_ascending() {
        let mut account = Account::empty(address(1));
        let high = AssetId::from_bytes([200; 32]);
        let low = AssetId::from_bytes([3; 32]);
        account.credit(high, Amount::new(1)).unwrap();
        account.credit(low, Amount::new(2)).unwrap();
        account.credit(AssetId::ROOT, Amount::new(3)).unwrap();
        let assets: Vec<_> = account.balances().map(|(asset, _)| *asset).collect();
        assert_eq!(assets, vec![AssetId::ROOT, low, high]);
        account.debit(low, Amount::new(2)).unwrap();
        assert_eq!(account.balance(low), Amount::ZERO);
        assert_eq!(account.balance(high), Amount::new(1));
        account.check().unwrap();
    }

    #[test]
    fn a_debit_of_the_whole_balance_leaves_the_balance_unstored() {
        let mut account = Account::empty(address(1));
        account.credit(AssetId::ROOT, Amount::MAX).unwrap();
        account.debit(AssetId::ROOT, Amount::MAX).unwrap();
        assert_eq!(account.balances().count(), 0);
        assert_eq!(account, Account::empty(address(1)));
    }

    #[test]
    fn each_field_alone_makes_an_account_exist() {
        let mut vote = Account::empty(address(2));
        vote.set_vote(Some(vec![VoteEntry {
            validator: name("validatoraa"),
            basis_points: 1,
        }]));
        assert!(vote.exists());
        vote.set_vote(None);
        assert!(!vote.exists());

        let mut keyed = Account::empty(address(2));
        keyed.set_auth(AuthRecord::Key(key(1)));
        assert!(keyed.exists() && keyed.auth().account_key() == Some(&key(1)));
        keyed.set_auth(AuthRecord::None);
        assert!(!keyed.exists());
    }

    #[test]
    fn the_validator_flag_never_returns_to_false() {
        let mut account = Account::empty(address(3));
        account.mark_validator();
        account.set_nonce(0);
        account.set_name(None);
        assert!(account.ever_validator() && account.exists());
    }

    #[test]
    fn check_judges_the_vote_order_and_the_stored_balances() {
        let entry = |text: &str| VoteEntry {
            validator: name(text),
            basis_points: 100,
        };
        let mut account = Account::empty(address(4));
        account.set_vote(Some(vec![entry("bob"), entry("carol")]));
        account.check().unwrap();
        account.set_vote(Some(vec![entry("carol"), entry("bob")]));
        assert!(account.check().is_err(), "out of order");
        account.set_vote(Some(vec![entry("bob"), entry("bob")]));
        assert!(account.check().is_err(), "a repeat");
        account.set_vote(None);
        account.balances.insert(AssetId::ROOT, Amount::ZERO);
        assert!(account.check().is_err(), "a stored 0");
    }

    #[test]
    fn check_judges_the_vote_shares_and_the_multisig_record() {
        let mut account = Account::empty(address(6));
        account.set_vote(Some(vec![VoteEntry {
            validator: name("bob"),
            basis_points: 0,
        }]));
        assert!(account.check().is_err(), "a share of 0");
        account.set_vote(None);

        let multisig =
            |threshold, members: Vec<AnyPublicKey>| AuthRecord::Multisig { threshold, members };
        for (record, good) in [
            (multisig(1, vec![key(1), key(2)]), true),
            (multisig(2, vec![key(1), key(2)]), true),
            (
                multisig(5, vec![key(1), key(2), key(3), key(4), key(5)]),
                true,
            ),
            (multisig(0, vec![key(1), key(2)]), false),
            (multisig(3, vec![key(1), key(2)]), false),
            (multisig(1, vec![key(1)]), false),
            (multisig(1, vec![key(1), key(1)]), false),
            (AuthRecord::Key(key(1)), true),
            (
                AuthRecord::KeyAndSecond {
                    account: key(1),
                    second: key(2),
                },
                true,
            ),
        ] {
            account.set_auth(record);
            assert_eq!(account.check().is_ok(), good, "{:?}", account.auth());
        }
    }

    #[test]
    fn a_clone_shares_the_authentication_record() {
        let mut account = Account::empty(address(5));
        account.set_auth(AuthRecord::Multisig {
            threshold: 2,
            members: vec![key(1), key(2), key(3)],
        });
        let image = account.clone();
        assert!(Arc::ptr_eq(&account.auth, &image.auth));
        account.set_auth(AuthRecord::None);
        assert!(image.auth().is_multisig(), "the image keeps the old record");
    }
}
