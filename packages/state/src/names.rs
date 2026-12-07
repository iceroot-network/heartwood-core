//! The name registry (`docs/spec/names.md`, sections 2, 6 and 7).
//!
//! Group ID2-D. A name never becomes free: it moves only by `NAME_CLAIM`, and the name of an account
//! that is or ever was a validator never moves. The registry keeps these invariants after every
//! transaction: each name has exactly one holder and each account holds at most one name (the
//! account record is the other side, `Account::name`); the record's holder is the account that
//! holds the name; a validator's name is its account's name; a moved name keeps its registration
//! height. The syntax and the lists are in `heartwood_crypto::validation::names`.
//!
//! [`NameRegistry::register_on`] and [`NameRegistry::transfer_on`] are the whole change of a
//! registration and of a move (registry and accounts); the ledger's `register_name` and
//! `transfer_name` journal the images and then call them.
use std::collections::BTreeMap;
use std::sync::OnceLock;

use heartwood_crypto::Params;
use heartwood_crypto::validation::names::{NameError, NameRules, RulesError, check_name};
use heartwood_primitives::{Address, Name};

use crate::accounts::AccountRepository;
use crate::errors::StateError;
use crate::refusal::Refusal;
use crate::undo::set_or_remove;

/// A registered name (`names.md`, section 7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameRecord {
    /// The account that holds the name.
    pub holder: Address,
    /// The height of the registration (1 for a genesis name).
    pub registered_at: u32,
    /// The number of claims; 0 at registration.
    pub transfer_count: u32,
    /// The height of the latest claim; 0 if never claimed.
    pub last_claim_at: u32,
}

/// The names of the state, ascending bytewise.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NameRegistry {
    records: BTreeMap<Name, NameRecord>,
}

impl NameRegistry {
    /// An empty registry.
    pub fn new() -> NameRegistry {
        NameRegistry::default()
    }

    /// The record of `name`.
    pub fn get(&self, name: &Name) -> Option<&NameRecord> {
        self.records.get(name)
    }

    /// The number of names.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether no name is registered.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The names with their records, ascending bytewise.
    pub fn iter(&self) -> impl Iterator<Item = (&Name, &NameRecord)> {
        self.records.iter()
    }

    /// Insert, replace or (with `None`) remove a record. Used by the ledger (journaled) and by the
    /// records' import and the undo.
    pub fn set(&mut self, name: Name, record: Option<NameRecord>) {
        set_or_remove(&mut self.records, name, record);
    }

    /// Whether `name` may be registered: the substring rule (lifted in the genesis block), the
    /// reserved names, the banned words, and that no account holds it, in that order
    /// (`name_forbidden_substring`, `name_reserved`, `name_banned`, `name_taken`, as
    /// [`StateError::Refused`]).
    pub fn check_new_name(
        &self,
        name: &Name,
        rules: &NameRules,
        in_genesis: bool,
    ) -> Result<(), StateError> {
        check_name(name.as_str(), rules, in_genesis).map_err(|error| match error {
            NameError::ForbiddenSubstring => StateError::Refused(Refusal::NameForbiddenSubstring),
            NameError::Reserved => StateError::Refused(Refusal::NameReserved),
            NameError::Banned => StateError::Refused(Refusal::NameBanned),
            // A `Name` is well formed by construction, so this arm is a caller that built the
            // rules from something else.
            NameError::BadName => StateError::Invariant("a name value is not well formed"),
        })?;
        if self.records.contains_key(name) {
            return Err(StateError::Refused(Refusal::NameTaken));
        }
        Ok(())
    }

    /// Register `name` to `holder` at `height`: transfer count 0, last claim 0. A name that is
    /// registered already is `name_taken` and nothing changes.
    pub fn register(&mut self, name: Name, holder: Address, height: u32) -> Result<(), StateError> {
        if self.records.contains_key(&name) {
            return Err(StateError::Refused(Refusal::NameTaken));
        }
        self.records.insert(
            name,
            NameRecord {
                holder,
                registered_at: height,
                transfer_count: 0,
                last_claim_at: 0,
            },
        );
        Ok(())
    }

    /// Move `name` to `new_holder` at `height`: the holder changes, the transfer count grows by 1,
    /// the last claim becomes `height`, the registration height stays. A name that is not
    /// registered, or a count that cannot grow, is an invariant error and nothing changes.
    pub fn transfer(
        &mut self,
        name: &Name,
        new_holder: Address,
        height: u32,
    ) -> Result<(), StateError> {
        let record = self
            .records
            .get_mut(name)
            .ok_or(StateError::Invariant("a name that is not registered moved"))?;
        let count = record
            .transfer_count
            .checked_add(1)
            .ok_or(StateError::Invariant("a name's transfer count overflowed"))?;
        record.holder = new_holder;
        record.transfer_count = count;
        record.last_claim_at = height;
        Ok(())
    }

    /// Check the invariants against the accounts that hold the names (`names.md`, section 7,
    /// items 1 and 2): each record's holder is an account that holds that name, and each name an
    /// account holds has a record whose holder is that account. Items 3 and 4 belong to the
    /// validator set and to [`NameRegistry::transfer`].
    pub fn check(&self, accounts: &AccountRepository) -> Result<(), StateError> {
        for (name, record) in &self.records {
            let held = accounts
                .get(&record.holder)
                .and_then(|account| account.name());
            if held != Some(name) {
                return Err(StateError::Invariant(
                    "a name's holder does not hold the name",
                ));
            }
        }
        for (address, account) in accounts.iter() {
            if let Some(name) = account.name()
                && self.records.get(name).map(|r| &r.holder) != Some(address)
            {
                return Err(StateError::Invariant(
                    "an account holds a name that is not recorded for it",
                ));
            }
        }
        Ok(())
    }

    /// Register `name` to `holder` at `height` in the registry and on the account, in one step:
    /// the shared body of the ledger's `register_name`. An account that holds a name already, or a
    /// name that is registered, is refused and nothing changes.
    pub fn register_on(
        &mut self,
        accounts: &mut AccountRepository,
        name: Name,
        holder: Address,
        height: u32,
    ) -> Result<(), StateError> {
        if accounts
            .get(&holder)
            .is_some_and(|account| account.name().is_some())
        {
            return Err(StateError::Refused(Refusal::AlreadyHasName));
        }
        self.register(name.clone(), holder, height)?;
        let marked = accounts.modify(holder, |account| {
            account.set_name(Some(name.clone()));
            Ok(())
        });
        if let Err(error) = marked {
            self.records.remove(&name);
            return Err(error);
        }
        Ok(())
    }

    /// Move `name` to `new_holder` at `height` in the registry and on both accounts, in one step:
    /// the shared body of the ledger's `transfer_name`. The old holder holds no name afterwards;
    /// its nonce is not touched here. The claim's rules have judged the move before this runs, so
    /// a name that is not registered, a holder that does not hold it, a new holder that holds a
    /// name or is the old holder, and a transfer count that cannot grow are all
    /// [`StateError::Invariant`], found before anything is changed.
    pub fn transfer_on(
        &mut self,
        accounts: &mut AccountRepository,
        name: &Name,
        new_holder: Address,
        height: u32,
    ) -> Result<(), StateError> {
        let record = self
            .records
            .get(name)
            .ok_or(StateError::Invariant("a name that is not registered moved"))?;
        let old_holder = record.holder;
        if record.transfer_count.checked_add(1).is_none() {
            return Err(StateError::Invariant("a name's transfer count overflowed"));
        }
        if old_holder == new_holder {
            return Err(StateError::Invariant("a name moved to its own holder"));
        }
        if accounts.get(&old_holder).and_then(|account| account.name()) != Some(name) {
            return Err(StateError::Invariant(
                "the holder of a moved name does not hold it",
            ));
        }
        if accounts
            .get(&new_holder)
            .is_some_and(|account| account.name().is_some())
        {
            return Err(StateError::Invariant("a name moved to a holder of a name"));
        }
        accounts.modify(old_holder, |account| {
            account.set_name(None);
            Ok(())
        })?;
        accounts.modify(new_holder, |account| {
            account.set_name(Some(name.clone()));
            Ok(())
        })?;
        self.transfer(name, new_holder, height)
    }
}

/// The name lists of the milestone `params` (`names.listVersion`). List version 1 is parsed once
/// per process; a version this release does not know, or a milestone that does not set the key,
/// is an invariant error (a node checks its milestones before it starts).
pub fn name_rules(params: &Params) -> Result<NameRules, StateError> {
    let version = params.names_list_version.ok_or(StateError::Invariant(
        "the milestone does not set names.listVersion",
    ))?;
    if version == 1 {
        static V1: OnceLock<Result<NameRules, RulesError>> = OnceLock::new();
        return V1
            .get_or_init(|| NameRules::for_version(1))
            .clone()
            .map_err(rules_error);
    }
    NameRules::for_version(u32::from(version)).map_err(rules_error)
}

fn rules_error(error: RulesError) -> StateError {
    match error {
        RulesError::UnknownVersion(_) => {
            StateError::Invariant("the milestone names a list version this release does not know")
        }
        RulesError::MalformedList(_) => StateError::Invariant("the shipped name list is malformed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::accounts::Account;
    use crate::testkit::{Rng, random_parts};

    fn address(byte: u8) -> Address {
        Address::from_bytes([byte; 32])
    }

    fn name(text: &str) -> Name {
        Name::new(text).unwrap()
    }

    fn rules() -> NameRules {
        NameRules::for_version(1).unwrap()
    }

    #[test]
    fn a_new_name_is_judged_in_the_order_of_names_md() {
        let mut registry = NameRegistry::new();
        registry.register(name("alice"), address(1), 5).unwrap();
        let rules = rules();
        let code = |text: &str, in_genesis: bool| {
            registry
                .check_new_name(&name(text), &rules, in_genesis)
                .err()
                .and_then(|error| error.code())
        };
        assert_eq!(code("iceroot", false), Some("name_forbidden_substring"));
        assert_eq!(
            code("myheartwoodpool", false),
            Some("name_forbidden_substring")
        );
        assert_eq!(code("iceroot", true), None);
        assert_eq!(code("admin", false), Some("name_reserved"));
        assert_eq!(code("administrator", false), None);
        assert_eq!(code("xscammerx", false), Some("name_banned"));
        assert_eq!(code("alice", false), Some("name_taken"));
        assert_eq!(code("alice", true), Some("name_taken"));
        assert_eq!(code("bob", false), None);
    }

    #[test]
    fn a_registration_and_a_move_keep_the_heights_and_the_count() {
        let mut registry = NameRegistry::new();
        let before = registry.clone();
        registry.register(name("alice"), address(1), 5).unwrap();
        assert_eq!(registry.len(), 1);
        let record = registry.get(&name("alice")).unwrap();
        assert_eq!(
            (
                record.holder,
                record.registered_at,
                record.transfer_count,
                record.last_claim_at
            ),
            (address(1), 5, 0, 0)
        );
        // A second registration of the name changes nothing.
        let snapshot = registry.clone();
        assert_eq!(
            registry
                .register(name("alice"), address(2), 6)
                .unwrap_err()
                .code(),
            Some("name_taken")
        );
        assert_eq!(registry, snapshot);
        registry.transfer(&name("alice"), address(2), 9).unwrap();
        registry.transfer(&name("alice"), address(3), 12).unwrap();
        let record = registry.get(&name("alice")).unwrap();
        assert_eq!(
            (
                record.holder,
                record.registered_at,
                record.transfer_count,
                record.last_claim_at
            ),
            (address(3), 5, 2, 12)
        );
        // A move of a name nobody holds is a broken caller, not a refusal.
        assert!(matches!(
            registry.transfer(&name("bob"), address(1), 1),
            Err(StateError::Invariant(_))
        ));
        assert!(before.is_empty());
    }

    #[test]
    fn the_account_side_follows_a_registration_and_a_move() {
        let mut registry = NameRegistry::new();
        let mut accounts = AccountRepository::new();
        registry
            .register_on(&mut accounts, name("alice"), address(1), 2)
            .unwrap();
        registry.check(&accounts).unwrap();
        assert_eq!(accounts.holder_of_name(&name("alice")), Some(&address(1)));
        // The holder may not take a second name; nothing changes on a refusal.
        let snapshot = (registry.clone(), accounts.clone());
        assert_eq!(
            registry
                .register_on(&mut accounts, name("bob"), address(1), 3)
                .unwrap_err()
                .code(),
            Some("already_has_name")
        );
        assert_eq!((registry.clone(), accounts.clone()), snapshot);
        // A move to an account that holds a name is refused and changes nothing.
        registry
            .register_on(&mut accounts, name("bob"), address(2), 3)
            .unwrap();
        let snapshot = (registry.clone(), accounts.clone());
        assert!(matches!(
            registry.transfer_on(&mut accounts, &name("alice"), address(2), 4),
            Err(StateError::Invariant(_))
        ));
        assert_eq!((registry.clone(), accounts.clone()), snapshot);
        // A move to its own holder is a broken caller.
        assert!(matches!(
            registry.transfer_on(&mut accounts, &name("alice"), address(1), 4),
            Err(StateError::Invariant(_))
        ));
        assert_eq!((registry.clone(), accounts.clone()), snapshot);
        // A move to a fresh account: the old holder holds nothing and, with nothing else, is gone.
        registry
            .transfer_on(&mut accounts, &name("alice"), address(3), 5)
            .unwrap();
        registry.check(&accounts).unwrap();
        assert!(accounts.get(&address(1)).is_none());
        assert_eq!(accounts.holder_of_name(&name("alice")), Some(&address(3)));
    }

    #[test]
    fn the_check_finds_a_record_and_an_account_that_disagree() {
        let mut registry = NameRegistry::new();
        let mut accounts = AccountRepository::new();
        registry
            .register_on(&mut accounts, name("alice"), address(1), 2)
            .unwrap();
        // A record whose holder holds another name, and an account whose name has no record.
        let mut wrong = registry.clone();
        wrong.set(
            name("alice"),
            Some(NameRecord {
                holder: address(9),
                registered_at: 2,
                transfer_count: 0,
                last_claim_at: 0,
            }),
        );
        assert!(wrong.check(&accounts).is_err());
        let mut named = Account::empty(address(5));
        named.set_name(Some(name("zed")));
        accounts.put(named).unwrap();
        assert!(registry.check(&accounts).is_err());
    }

    #[test]
    fn the_registry_of_a_random_state_passes_the_check() {
        let mut rng = Rng::new(0x4e41_4d45);
        for _ in 0..40 {
            let size = 3 + rng.index(30);
            let parts = random_parts(&mut rng, size);
            parts.ledger.names().check(parts.ledger.accounts()).unwrap();
        }
    }

    #[test]
    fn the_list_version_comes_from_the_milestone() {
        use heartwood_crypto::Milestones;
        use heartwood_primitives::Hrp;
        let text = |extra: &str| {
            format!(
                r#"{{"milestones": [{{"height": 1, "activeValidators": 1, "blockTime": 8,
                "block.headerVersions": [1], "transaction.formats": [1], "feeBasisPoints": 9000,
                "block.maxTransactions": 150, "block.maxPayload": 4194304,
                "block.maxTransactionBytes": 32768, "dynamicFees.minFee": "31250000000000",
                "dynamicFees.witnessAllowance": {{"ml-dsa-65": 3000}}{extra}}}]}}"#
            )
        };
        let set = Milestones::load(&text(r#", "names.listVersion": 1"#), Hrp::Tice).unwrap();
        let rules = name_rules(set.at(2)).unwrap();
        assert_eq!(rules.version(), 1);
        // The parsed list is shared between calls and equal to a fresh parse.
        assert_eq!(rules, NameRules::for_version(1).unwrap());
        let unset = Milestones::load(&text(""), Hrp::Tice).unwrap();
        assert!(matches!(
            name_rules(unset.at(2)),
            Err(StateError::Invariant(_))
        ));
    }
}
