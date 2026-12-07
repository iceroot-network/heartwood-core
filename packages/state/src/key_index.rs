//! The key index (`docs/spec/state.md`, Key index; `operations.md`, section 6).
//!
//! Group ID2-E. One entry per key id, holding a set of memberships `(role, holder)` ordered by
//! role code and then holder. Consensus, node and `proven` memberships stay for ever; an account
//! key, a second key and a multisig member leave when the key is replaced or the record converted,
//! and only for the account that held it. [`KeyIndex::check_introduction`] is the uniqueness rule
//! of `operations.md` section 6, one function for every introduction of a key.

use std::collections::{BTreeMap, BTreeSet};

use heartwood_primitives::{Address, KeyId};

use crate::errors::StateError;
use crate::refusal::Refusal;
use crate::validators::ValidatorSet;

/// The role of a membership; the codes are those of the digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MembershipRole {
    /// 0: the holder's current account key.
    Account,
    /// 1: the holder's current second key.
    Second,
    /// 2: a validator's consensus key, current, pending or replaced.
    Consensus,
    /// 3: a validator's node key, current or replaced.
    Node,
    /// 6: a current multisig member of the holder.
    Member,
    /// 7: a second key or rotated-in account key the holder proved possession of.
    Proven,
}

impl MembershipRole {
    /// The code of the digest: 0, 1, 2, 3, 6, 7 (4 and 5 are not used).
    pub const fn code(self) -> u8 {
        match self {
            MembershipRole::Account => 0,
            MembershipRole::Second => 1,
            MembershipRole::Consensus => 2,
            MembershipRole::Node => 3,
            MembershipRole::Member => 6,
            MembershipRole::Proven => 7,
        }
    }

    /// The role of a code; 4, 5 and every other value have none.
    pub const fn from_code(code: u8) -> Option<MembershipRole> {
        match code {
            0 => Some(MembershipRole::Account),
            1 => Some(MembershipRole::Second),
            2 => Some(MembershipRole::Consensus),
            3 => Some(MembershipRole::Node),
            6 => Some(MembershipRole::Member),
            7 => Some(MembershipRole::Proven),
            _ => None,
        }
    }

    /// Whether the role is a server membership (consensus or node).
    pub const fn is_server(self) -> bool {
        matches!(self, MembershipRole::Consensus | MembershipRole::Node)
    }

    /// Whether the role is account-side (account, second, proven or member).
    pub const fn is_account_side(self) -> bool {
        !self.is_server()
    }
}

/// A key's membership: the role it plays and the account it plays it for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Membership {
    /// The role.
    pub role: MembershipRole,
    /// The holder's address.
    pub holder: Address,
}

impl Membership {
    /// The membership of `holder` in `role`.
    pub const fn new(role: MembershipRole, holder: Address) -> Membership {
        Membership { role, holder }
    }
}

/// The key being introduced, with what the rule needs to know about the sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Introduction {
    /// The account key carried at nonce 1 (stage 4): a server membership is `key_is_validator_key`;
    /// an `account`, `second` or `proven` membership of any holder (a `member` one does not count)
    /// is `key_in_use`.
    FirstTransactionKey,
    /// A second key, or the new key of a `KEY_ROTATE`: any server membership is
    /// `key_is_validator_key`, any account-side membership of any holder (the sender's retired keys
    /// included) is `key_in_use`.
    SecondOrRotationKey,
    /// A multisig member: a server membership is `key_is_validator_key`; the sender's account key,
    /// second key or the carried key is `key_equals_account_key`; the current account or second
    /// key of another account is `key_in_use`.
    MultisigMember {
        /// The sender's account key id, if it has one.
        account_key: Option<KeyId>,
        /// The sender's second key id, if it has one.
        second_key: Option<KeyId>,
        /// The key id the transaction carries, if it carries one.
        carried: Option<KeyId>,
    },
    /// A consensus key: any membership at all, or the carried key, is `key_in_use`.
    ConsensusKey {
        /// The key id the transaction carries, if it carries one.
        carried: Option<KeyId>,
    },
    /// A node key: any membership but `node`, or the carried key, is `key_in_use`.
    NodeKey {
        /// The key id the transaction carries, if it carries one.
        carried: Option<KeyId>,
    },
}

/// The memberships of every key id on record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeyIndex {
    entries: BTreeMap<KeyId, BTreeSet<Membership>>,
}

impl KeyIndex {
    /// An empty index.
    pub fn new() -> KeyIndex {
        KeyIndex::default()
    }

    /// The memberships of `key`.
    pub fn memberships(&self, key: &KeyId) -> Option<&BTreeSet<Membership>> {
        self.entries.get(key)
    }

    /// Whether `key` has the membership `membership`.
    pub fn has(&self, key: &KeyId, membership: &Membership) -> bool {
        (self.entries.get(key)).is_some_and(|set| set.contains(membership))
    }

    /// Whether `key` has a membership of any holder whose role passes `role`.
    fn has_role(&self, key: &KeyId, role: impl Fn(MembershipRole) -> bool) -> bool {
        (self.entries.get(key)).is_some_and(|set| set.iter().any(|m| role(m.role)))
    }

    /// The entries, ascending by key id.
    pub fn iter(&self) -> impl Iterator<Item = (&KeyId, &BTreeSet<Membership>)> {
        self.entries.iter()
    }

    /// The number of key ids on record.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no key is on record.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether `key` has a server (consensus or node) membership of any holder.
    pub fn has_server(&self, key: &KeyId) -> bool {
        self.has_role(key, MembershipRole::is_server)
    }

    /// Whether `key` has an account-side membership of any holder, `member` included: the rows of a
    /// second key and of a rotation target. The other rows use
    /// [`has_account_second_or_proven`](KeyIndex::has_account_second_or_proven) and
    /// [`is_current_account_or_second_key`](KeyIndex::is_current_account_or_second_key).
    pub fn has_account_side(&self, key: &KeyId) -> bool {
        self.has_role(key, MembershipRole::is_account_side)
    }

    /// Whether `key` has an `account`, `second` or `proven` membership of any holder: the rows of
    /// the carried key at nonce 1 (stage 4), for which a `member` membership does not count (a
    /// first key must not be blockable by naming it as a member).
    pub fn has_account_second_or_proven(&self, key: &KeyId) -> bool {
        self.has_role(key, |role| {
            matches!(
                role,
                MembershipRole::Account | MembershipRole::Second | MembershipRole::Proven
            )
        })
    }

    /// Whether `key` is the current account key or second key of some account (the row of a
    /// multisig member): `account` or `second` memberships only.
    pub fn is_current_account_or_second_key(&self, key: &KeyId) -> bool {
        self.entries.get(key).is_some_and(|set| {
            set.iter()
                .any(|m| matches!(m.role, MembershipRole::Account | MembershipRole::Second))
        })
    }

    /// Add a membership; returns whether it was new.
    pub fn add(&mut self, key: KeyId, membership: Membership) -> bool {
        self.entries.entry(key).or_default().insert(membership)
    }

    /// Remove a membership, and the entry when it empties; returns whether it was there.
    pub fn remove(&mut self, key: &KeyId, membership: &Membership) -> bool {
        let Some(set) = self.entries.get_mut(key) else {
            return false;
        };
        let removed = set.remove(membership);
        if set.is_empty() {
            self.entries.remove(key);
        }
        removed
    }

    /// Replace the whole entry of `key` (an undo restores exactly the previous memberships); an
    /// empty or absent `memberships` removes the entry.
    pub fn restore(&mut self, key: KeyId, memberships: Option<BTreeSet<Membership>>) {
        match memberships {
            Some(set) if !set.is_empty() => {
                self.entries.insert(key, set);
            }
            _ => {
                self.entries.remove(&key);
            }
        }
    }

    /// The uniqueness rule of `operations.md` section 6 for introducing `key` as `introduction`:
    /// the first failing row names the refusal ([`StateError::Refused`]).
    pub fn check_introduction(
        &self,
        key: &KeyId,
        introduction: &Introduction,
    ) -> Result<(), StateError> {
        let refuse = |refusal: Refusal| Err(StateError::Refused(refusal));
        match introduction {
            Introduction::FirstTransactionKey => {
                if self.has_server(key) {
                    return refuse(Refusal::KeyIsValidatorKey);
                }
                // A `member` membership does not count: a first key must not be blockable by
                // naming it as a member of another account.
                if self.has_account_second_or_proven(key) {
                    return refuse(Refusal::KeyInUse);
                }
            }
            Introduction::SecondOrRotationKey => {
                if self.has_server(key) {
                    return refuse(Refusal::KeyIsValidatorKey);
                }
                if self.has_account_side(key) {
                    return refuse(Refusal::KeyInUse);
                }
            }
            Introduction::MultisigMember {
                account_key,
                second_key,
                carried,
            } => {
                if self.has_server(key) {
                    return refuse(Refusal::KeyIsValidatorKey);
                }
                let own = [account_key, second_key, carried];
                if own.iter().any(|candidate| candidate.as_ref() == Some(key)) {
                    return refuse(Refusal::KeyEqualsAccountKey);
                }
                // The sender's own current keys were caught above, so a current account or second
                // key found here belongs to another account.
                if self.is_current_account_or_second_key(key) {
                    return refuse(Refusal::KeyInUse);
                }
            }
            Introduction::ConsensusKey { carried } => {
                if self.entries.contains_key(key) || carried.as_ref() == Some(key) {
                    return refuse(Refusal::KeyInUse);
                }
            }
            Introduction::NodeKey { carried } => {
                let other_role = self
                    .entries
                    .get(key)
                    .is_some_and(|set| set.iter().any(|m| m.role != MembershipRole::Node));
                if other_role || carried.as_ref() == Some(key) {
                    return refuse(Refusal::KeyInUse);
                }
            }
        }
        Ok(())
    }

    /// Check the server side of the index against the validator records: every validator's
    /// consensus key, pending consensus key and node key has its `(consensus | node, account)`
    /// membership; every `consensus` or `node` membership names a validator; a key with a server
    /// membership has no account-side one; and a key with a `consensus` membership has that one
    /// membership only (a consensus key is one validator's, alone; node keys may be shared).
    pub fn check_validators(&self, validators: &ValidatorSet) -> Result<(), StateError> {
        let has = |key: &KeyId, role: MembershipRole, holder: &Address| {
            self.has(key, &Membership::new(role, *holder))
        };
        for record in validators.iter() {
            let account = &record.account;
            if !has(
                &record.keys.consensus.key_id(),
                MembershipRole::Consensus,
                account,
            ) {
                return Err(StateError::Invariant(
                    "a validator's consensus key has no membership",
                ));
            }
            if !has(&record.keys.node.key_id(), MembershipRole::Node, account) {
                return Err(StateError::Invariant(
                    "a validator's node key has no membership",
                ));
            }
            if let Some((pending, _)) = &record.keys.pending_consensus
                && !has(&pending.key_id(), MembershipRole::Consensus, account)
            {
                return Err(StateError::Invariant(
                    "a validator's pending consensus key has no membership",
                ));
            }
        }
        for set in self.entries.values() {
            let server = set.iter().any(|m| m.role.is_server());
            if !server {
                continue;
            }
            if set.iter().any(|m| m.role.is_account_side()) {
                return Err(StateError::Invariant(
                    "a server key also has an account-side membership",
                ));
            }
            for membership in set {
                if validators.get(&membership.holder).is_none() {
                    return Err(StateError::Invariant(
                        "a server membership names an account that is not a validator",
                    ));
                }
            }
            let consensus = set
                .iter()
                .filter(|m| m.role == MembershipRole::Consensus)
                .count();
            if consensus > 0 && set.len() != 1 {
                return Err(StateError::Invariant(
                    "a consensus key is shared with another membership",
                ));
            }
        }
        Ok(())
    }

    /// Every consensus membership against `kept`, the key ids each validator may hold as
    /// consensus keys (on a chain that enforces finality: its current key, its pending key and
    /// its history's key ids): a membership whose key is not among its holder's is refused.
    pub(crate) fn check_consensus_kept(
        &self,
        kept: &BTreeMap<Address, BTreeSet<KeyId>>,
    ) -> Result<(), StateError> {
        for (key, set) in &self.entries {
            for membership in set.iter().filter(|m| m.role == MembershipRole::Consensus) {
                if !(kept.get(&membership.holder)).is_some_and(|keys| keys.contains(key)) {
                    return Err(StateError::Invariant(
                        "a consensus membership is not a current, pending or replaced key of its validator",
                    ));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn consensus(holder: u8) -> Membership {
        Membership::new(MembershipRole::Consensus, Address::from_bytes([holder; 32]))
    }

    /// Plain key ids and holders: the index's consensus memberships are exactly the keys each
    /// holder may hold; one more membership, of a key its holder may not hold or of a holder
    /// that is not listed, is refused, and a membership of another role is not looked at.
    #[test]
    fn the_consensus_memberships_are_exactly_the_kept_keys() {
        let mut index = KeyIndex::new();
        for (key, holder) in [(1, 0xA1), (2, 0xA1), (3, 0xA1), (4, 0xB2)] {
            index.add(KeyId([key; 32]), consensus(holder));
        }
        index.add(
            KeyId([9; 32]),
            Membership::new(MembershipRole::Account, Address::from_bytes([0xC3; 32])),
        );
        let mut kept = BTreeMap::new();
        kept.insert(
            Address::from_bytes([0xA1; 32]),
            BTreeSet::from([KeyId([1; 32]), KeyId([2; 32]), KeyId([3; 32])]),
        );
        kept.insert(
            Address::from_bytes([0xB2; 32]),
            BTreeSet::from([KeyId([4; 32]), KeyId([5; 32])]),
        );
        assert_eq!(index.check_consensus_kept(&kept), Ok(()));
        let refused = Err(StateError::Invariant(
            "a consensus membership is not a current, pending or replaced key of its validator",
        ));
        let mut stray = index.clone();
        stray.add(KeyId([6; 32]), consensus(0xB2));
        assert_eq!(stray.check_consensus_kept(&kept), refused);
        let mut unlisted = index.clone();
        unlisted.add(KeyId([7; 32]), consensus(0xD4));
        assert_eq!(unlisted.check_consensus_kept(&kept), refused);
        let mut fewer = kept.clone();
        fewer.insert(
            Address::from_bytes([0xA1; 32]),
            BTreeSet::from([KeyId([1; 32]), KeyId([2; 32])]),
        );
        assert_eq!(index.check_consensus_kept(&fewer), refused);
    }
}
