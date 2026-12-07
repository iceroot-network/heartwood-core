//! The ledger: the records that the transaction rules read and write, with every write journaled.
//!
//! The ledger holds the accounts, the validators, the key index, the names, the
//! supply counters, the incremental vote weights and, from the block at which the asset layer takes
//! effect, the registry of the native assets. Handlers read through the accessors and change
//! state only through the methods below, so that
//!
//! - the first touch of a record in a scope keeps its before-image in the innermost open
//!   [`UndoLog`] ([`Ledger::begin_scope`], [`Ledger::end_scope`], [`Ledger::restore`]); scopes
//!   nest, so a block's scope holds the images of everything its transactions' scopes touched, and
//!   a write outside any scope is not journaled (the genesis build, a records import);
//! - balances change only through [`Ledger::credit`] and [`Ledger::debit`], which also keep the
//!   independent `hosted` accounting of the supply counters;
//! - an account that no longer exists ([`Account::exists`](crate::accounts::Account::exists)) is
//!   removed, and the account repository's name and validator-flag indexes and the vote weights
//!   follow each account change (the name registry's own records are written by
//!   [`Ledger::register_name`] and [`Ledger::transfer_name`]).

use heartwood_crypto::assets::{AuthorityRole, EscrowId, MetadataRef};
use heartwood_primitives::{Address, Amount, AssetId, KeyId, Name};

use crate::accounts::{Account, AccountRepository, VoteWeights};
use crate::assets::record::{AssetRecord, AuthoritySlot};
use crate::assets::registry::AssetRegistry;
use crate::errors::StateError;
use crate::escrow::{Escrow, EscrowEntry};
use crate::key_index::{KeyIndex, Membership};
use crate::names::NameRegistry;
use crate::refusal::Refusal;
use crate::supply::SupplyLedger;
use crate::undo::UndoLog;
use crate::validators::{ValidatorRecord, ValidatorSet};

/// The records of the state. Two ledgers are equal when their records are; the open undo scopes
/// are bookkeeping and do not count.
#[derive(Debug, Clone, Default)]
pub struct Ledger {
    accounts: AccountRepository,
    validators: ValidatorSet,
    key_index: KeyIndex,
    names: NameRegistry,
    supply: SupplyLedger,
    vote_weights: VoteWeights,
    /// The registry of the native assets: `None` until the migration `ac1-asset-record`.
    assets: Option<AssetRegistry>,
    /// The escrow: `None` until the migration `ac2-escrow`.
    escrow: Option<Escrow>,
    scopes: Vec<UndoLog>,
}

impl PartialEq for Ledger {
    fn eq(&self, other: &Ledger) -> bool {
        self.accounts == other.accounts
            && self.validators == other.validators
            && self.key_index == other.key_index
            && self.names == other.names
            && self.supply == other.supply
            && self.vote_weights == other.vote_weights
            && self.assets == other.assets
            && self.escrow == other.escrow
    }
}

impl Eq for Ledger {}

/// Raw mutable access to every part, without journaling: for the undo's restore, the records'
/// import and the genesis build only.
pub(crate) struct LedgerParts<'a> {
    pub(crate) accounts: &'a mut AccountRepository,
    pub(crate) validators: &'a mut ValidatorSet,
    pub(crate) key_index: &'a mut KeyIndex,
    pub(crate) names: &'a mut NameRegistry,
    pub(crate) supply: &'a mut SupplyLedger,
    pub(crate) vote_weights: &'a mut VoteWeights,
    pub(crate) assets: &'a mut Option<AssetRegistry>,
    pub(crate) escrow: &'a mut Option<Escrow>,
}

impl Ledger {
    /// The ledger before the genesis block: no account, ROOT registered with zero counters.
    pub fn new() -> Ledger {
        Ledger::default()
    }

    /// The accounts.
    pub fn accounts(&self) -> &AccountRepository {
        &self.accounts
    }

    /// The account of `address`, if it exists.
    pub fn account(&self, address: &Address) -> Option<&Account> {
        self.accounts.get(address)
    }

    /// The validators.
    pub fn validators(&self) -> &ValidatorSet {
        &self.validators
    }

    /// The key index.
    pub fn key_index(&self) -> &KeyIndex {
        &self.key_index
    }

    /// The names.
    pub fn names(&self) -> &NameRegistry {
        &self.names
    }

    /// The supply counters.
    pub fn supply(&self) -> &SupplyLedger {
        &self.supply
    }

    /// The incremental vote weights.
    pub fn vote_weights(&self) -> &VoteWeights {
        &self.vote_weights
    }

    /// The registry of the native assets, `None` while the asset layer does not exist (before the
    /// block at which `seedbed.assets` takes effect).
    pub fn assets(&self) -> Option<&AssetRegistry> {
        self.assets.as_ref()
    }

    /// The escrow, `None` while it does not exist (before the block at which `seedbed.timeLocks`
    /// takes effect).
    pub fn escrow(&self) -> Option<&Escrow> {
        self.escrow.as_ref()
    }

    /// The units of `asset` held in open escrow entries (0 until the escrow exists).
    pub fn escrow_total(&self, asset: &AssetId) -> Result<Amount, StateError> {
        Ok(Amount::new(
            self.escrow.as_ref().map_or(0, |escrow| escrow.total(asset)),
        ))
    }

    /// The log of the innermost open scope: the before-images of what it has touched so far.
    pub(crate) fn open_scope(&self) -> Option<&UndoLog> {
        self.scopes.last()
    }

    pub(crate) fn parts_mut(&mut self) -> LedgerParts<'_> {
        LedgerParts {
            accounts: &mut self.accounts,
            validators: &mut self.validators,
            key_index: &mut self.key_index,
            names: &mut self.names,
            supply: &mut self.supply,
            vote_weights: &mut self.vote_weights,
            assets: &mut self.assets,
            escrow: &mut self.escrow,
        }
    }

    /// Open a scope inside the open one, if any: its undo log starts empty.
    pub fn begin_scope(&mut self) {
        self.scopes.push(UndoLog::new());
    }

    /// Close the innermost scope and hand over its undo log. The enclosing scope, if there is one,
    /// absorbs the images the log holds that it does not hold yet ([`UndoLog::absorb`]), so
    /// restoring the enclosing scope also undoes what the closed one did. With no scope open the
    /// log is empty.
    pub fn end_scope(&mut self) -> UndoLog {
        let closed = self.scopes.pop().unwrap_or_default();
        if let Some(enclosing) = self.scopes.last_mut() {
            enclosing.absorb(&closed);
        }
        closed
    }

    /// Put back what `log` holds (the machine does it for a refused transaction, and for a revert).
    /// Restoring a log leaves the open scopes as they are: the machine closes a scope before it
    /// restores it.
    pub fn restore(&mut self, log: &UndoLog) -> Result<(), StateError> {
        log.restore(self)
    }

    /// Credit `amount` of `asset` to `address`, creating the account if it does not exist. The
    /// asset's `hosted` counter grows by the same amount. A balance or a counter past 128 bits is
    /// `amount_overflow`, an asset that is not registered an invariant error; a credit of 0 changes
    /// nothing. A failing call changes nothing and journals nothing.
    pub fn credit(
        &mut self,
        address: Address,
        asset: AssetId,
        amount: Amount,
    ) -> Result<(), StateError> {
        let hosted = self.hosted_of(asset)?;
        if amount == Amount::ZERO {
            return Ok(());
        }
        hosted.checked_add(amount)?;
        let mut after = self
            .accounts
            .get(&address)
            .cloned()
            .unwrap_or_else(|| Account::empty(address));
        after.credit(asset, amount)?;
        self.write_account(address, Some(after))?;
        self.touch_supply(&asset);
        self.supply.record_credit(asset, amount)
    }

    /// Debit `amount` of `asset` from `address`; more than the balance (or any amount from an
    /// account that does not exist) is `insufficient_balance`. The asset's `hosted` counter
    /// shrinks by the same amount. An account left with nothing is removed. A debit of 0 changes
    /// nothing. A failing call changes nothing and journals nothing.
    pub fn debit(
        &mut self,
        address: Address,
        asset: AssetId,
        amount: Amount,
    ) -> Result<(), StateError> {
        let hosted = self.hosted_of(asset)?;
        if amount == Amount::ZERO {
            return Ok(());
        }
        let mut after = self
            .accounts
            .get(&address)
            .cloned()
            .ok_or(StateError::InsufficientBalance { asset })?;
        after.debit(asset, amount)?;
        hosted
            .checked_sub(amount)
            .ok_or(StateError::Invariant("a debit is larger than hosted"))?;
        self.write_account(address, after.exists().then_some(after))?;
        self.touch_supply(&asset);
        self.supply.record_debit(asset, amount)
    }

    /// Change the fields of the account of `address` other than its balances (the nonce, the
    /// authentication record, the name, the vote, the validator flag) with `change`; a closure that
    /// changes a balance is an invariant error. The account is created empty if absent and removed
    /// if it ends up not existing. The vote weights follow. A failing call changes nothing.
    pub fn modify_account<R>(
        &mut self,
        address: Address,
        change: impl FnOnce(&mut Account) -> Result<R, StateError>,
    ) -> Result<R, StateError> {
        let mut after = self
            .accounts
            .get(&address)
            .cloned()
            .unwrap_or_else(|| Account::empty(address));
        let result = change(&mut after)?;
        if after.address() != &address {
            return Err(StateError::Invariant(
                "an account change moved the account to another address",
            ));
        }
        let balances_kept = match self.accounts.get(&address) {
            Some(old) => old.balances().eq(after.balances()),
            None => after.balances().next().is_none(),
        };
        if !balances_kept {
            return Err(StateError::Invariant(
                "modify_account changed a balance; credit and debit are the way",
            ));
        }
        self.write_account(address, after.exists().then_some(after))?;
        Ok(result)
    }

    /// Insert a new validator record (a registration). A second record for one account is an
    /// invariant error: the registration rules refuse it before this runs.
    pub fn insert_validator(&mut self, record: ValidatorRecord) -> Result<(), StateError> {
        if self.validators.get(&record.account).is_some() {
            return Err(StateError::Invariant("a validator was registered twice"));
        }
        self.touch_validator(&record.account);
        self.validators.put(record);
        Ok(())
    }

    /// Change the validator record of `account`; absent is `not_validator`. The closure must leave
    /// the record under its own account. A failing call changes nothing.
    pub fn modify_validator<R>(
        &mut self,
        account: Address,
        change: impl FnOnce(&mut ValidatorRecord) -> Result<R, StateError>,
    ) -> Result<R, StateError> {
        let mut record = self
            .validators
            .get(&account)
            .cloned()
            .ok_or(StateError::Refused(Refusal::NotValidator))?;
        let result = change(&mut record)?;
        if record.account != account {
            return Err(StateError::Invariant(
                "a validator change moved the record to another account",
            ));
        }
        self.touch_validator(&account);
        self.validators.put(record);
        Ok(result)
    }

    /// Enact the pending consensus keys whose round is `round` (the round start's step 3). Returns
    /// the accounts that changed, ascending; a pending key whose round has passed is an invariant
    /// error ([`ValidatorSet::enact_pending`]) and nothing changes.
    pub fn enact_pending_keys(&mut self, round: u32) -> Result<Vec<Address>, StateError> {
        let due: Vec<Address> = self
            .validators
            .iter()
            .filter(|record| {
                record
                    .keys
                    .pending_consensus
                    .as_ref()
                    .is_some_and(|(_, at_round)| *at_round == round)
            })
            .map(|record| record.account)
            .collect();
        for account in &due {
            self.touch_validator(account);
        }
        self.validators.enact_pending(round)
    }

    /// The accounts whose pending consensus key `due` picks, ascending.
    pub fn pending_keys_where(&self, due: impl Fn(&ValidatorRecord) -> bool) -> Vec<Address> {
        self.validators
            .iter()
            .filter(|record| record.keys.pending_consensus.is_some() && due(record))
            .map(|record| record.account)
            .collect()
    }

    /// Enact the pending consensus keys of `accounts` (the start of a round by slot: the caller
    /// picked them with [`Ledger::pending_keys_where`]). Each record is journaled first.
    pub fn enact_pending_keys_of(&mut self, accounts: &[Address]) -> Result<(), StateError> {
        for account in accounts {
            self.touch_validator(account);
        }
        self.validators.enact_pending_of(accounts)
    }

    /// Add a membership to the key index. A membership already there is left as it is.
    pub fn add_membership(&mut self, key: KeyId, membership: Membership) -> Result<(), StateError> {
        let present = self.key_index.has(&key, &membership);
        if !present {
            self.touch_key(&key);
            self.key_index.add(key, membership);
        }
        Ok(())
    }

    /// Remove a membership from the key index; returns whether it was there.
    pub fn remove_membership(
        &mut self,
        key: KeyId,
        membership: &Membership,
    ) -> Result<bool, StateError> {
        let present = self.key_index.has(&key, membership);
        if present {
            self.touch_key(&key);
            self.key_index.remove(&key, membership);
        }
        Ok(present)
    }

    /// Register `name` to `holder` at `height`, in the registry and on the account. A name that is
    /// registered is `name_taken`, an account that holds a name `already_has_name`; nothing changes.
    /// The name plays no part in the vote weights, so they need no hook here.
    pub fn register_name(
        &mut self,
        name: Name,
        holder: Address,
        height: u32,
    ) -> Result<(), StateError> {
        self.touch_name(&name);
        self.touch_account(&holder);
        self.names
            .register_on(&mut self.accounts, name, holder, height)
    }

    /// Move `name` to `new_holder` at `height`: the registry record, and both accounts. The
    /// conditions are the rules' to judge before; a violated one is an invariant error and nothing
    /// changes ([`NameRegistry::transfer_on`]).
    pub fn transfer_name(
        &mut self,
        name: &Name,
        new_holder: Address,
        height: u32,
    ) -> Result<(), StateError> {
        let old_holder = self.names.get(name).map(|record| record.holder);
        self.touch_name(name);
        if let Some(old_holder) = old_holder {
            self.touch_account(&old_holder);
        }
        self.touch_account(&new_holder);
        self.names
            .transfer_on(&mut self.accounts, name, new_holder, height)
    }

    /// Replace the record of the name `name`, which must be registered, by `record`, journaled like
    /// any other write. The holder must stay the same: a record that moves a name is
    /// [`Ledger::transfer_name`]'s. For the migration drill only.
    #[cfg(feature = "migration-drill")]
    pub(crate) fn rewrite_name_record(
        &mut self,
        name: &Name,
        record: crate::names::NameRecord,
    ) -> Result<(), StateError> {
        let held = self.names.get(name).map(|old| old.holder);
        if held != Some(record.holder) {
            return Err(StateError::Invariant(
                "a rewritten name record is absent or names another holder",
            ));
        }
        self.touch_name(name);
        self.names.set(name.clone(), Some(record));
        Ok(())
    }

    /// Create the asset layer at the block `since`: the empty registry (the migration `ac1-asset-record`). A layer that
    /// exists is an invariant error. Journaled: a revert takes the layer away again.
    pub fn activate_assets(&mut self, since: u32) -> Result<(), StateError> {
        if self.assets.is_some() {
            return Err(StateError::Invariant("the asset layer exists already"));
        }
        self.touch_layer();
        self.assets = Some(AssetRegistry::new(since));
        Ok(())
    }

    /// Create the escrow at the block `since`, empty (the migration `ac2-escrow`). It needs the asset
    /// layer; one that exists already is an invariant error. Journaled.
    pub fn activate_escrow(&mut self, since: u32) -> Result<(), StateError> {
        if self.assets.is_none() || self.escrow.is_some() {
            return Err(StateError::Invariant(
                "the escrow needs the asset layer and exists once",
            ));
        }
        if let Some(scope) = self.scopes.last_mut() {
            scope.capture_escrow_layer(false);
        }
        self.escrow = Some(Escrow::new(since));
        Ok(())
    }

    /// Open the escrow entry `id`: the entry's amount leaves the sender's balance (`hosted` does not
    /// change, the units are still hosted), and the entry and its asset's total are written. A
    /// sender that holds less is `insufficient_balance`, a total past 128 bits `amount_overflow`, an
    /// open id or an asset that is not registered an invariant error; a failing call changes
    /// nothing.
    pub fn open_escrow_entry(
        &mut self,
        id: EscrowId,
        entry: EscrowEntry,
    ) -> Result<(), StateError> {
        let escrow = self
            .escrow
            .as_ref()
            .ok_or(StateError::Invariant("the escrow does not exist"))?;
        self.hosted_of(entry.asset)?;
        if escrow.get(&id).is_some() {
            return Err(StateError::Invariant("an escrow entry is open already"));
        }
        escrow
            .total(&entry.asset)
            .checked_add(entry.amount)
            .ok_or(StateError::AmountOverflow)?;
        let amount = Amount::new(entry.amount);
        let mut after = (self.accounts.get(&entry.sender).cloned())
            .ok_or(StateError::InsufficientBalance { asset: entry.asset })?;
        after.debit(entry.asset, amount)?;
        self.write_account(entry.sender, after.exists().then_some(after))?;
        self.touch_escrow(&id, &entry.asset);
        match self.escrow.as_mut() {
            Some(escrow) => escrow.open(id, entry).map_err(StateError::from),
            None => Err(StateError::Invariant("the escrow does not exist")),
        }
    }

    /// Close the escrow entry `id` and credit its units to `to` (the recipient of a claim, the
    /// sender of a refund); `hosted` does not change. The credit is the asset layer's fail-closed
    /// one: a balance past 128 bits is an invariant error. An entry that is not open is an
    /// invariant error (the rule judged it first). A failing call changes nothing.
    pub fn close_escrow_entry(
        &mut self,
        id: &EscrowId,
        to: Address,
    ) -> Result<EscrowEntry, StateError> {
        let entry = *self
            .escrow
            .as_ref()
            .ok_or(StateError::Invariant("the escrow does not exist"))?
            .get(id)
            .ok_or(StateError::Invariant("an escrow entry is not open"))?;
        let mut after = self
            .accounts
            .get(&to)
            .cloned()
            .unwrap_or_else(|| Account::empty(to));
        after
            .credit(entry.asset, Amount::new(entry.amount))
            .map_err(|_| StateError::Invariant("a credit of the escrow would pass 128 bits"))?;
        self.write_account(to, Some(after))?;
        self.touch_escrow(id, &entry.asset);
        match self.escrow.as_mut() {
            Some(escrow) => escrow.close(id).map_err(StateError::from),
            None => Err(StateError::Invariant("the escrow does not exist")),
        }
    }

    /// Register a native asset: its record in the registry and its counters, all 0, in the supply.
    /// An id that is registered is `asset_already_exists`; a state without the layer is an invariant
    /// error. A failing call changes nothing.
    pub fn register_native(&mut self, record: AssetRecord) -> Result<(), StateError> {
        let id = record.id;
        let registry = self
            .assets
            .as_ref()
            .ok_or(StateError::Invariant("the asset layer does not exist"))?;
        if registry.get(&id).is_some() || id.is_root() {
            return Err(crate::assets::refusal::AssetRefusal::AssetAlreadyExists.into());
        }
        self.touch_asset(&id);
        self.touch_supply(&id);
        self.supply.register_native(id)?;
        match self.assets.as_mut() {
            Some(registry) => registry.register_native(record),
            None => Err(StateError::Invariant("the asset layer does not exist")),
        }
    }

    /// Replace the metadata pointer of the registered asset `id` (`None`: no pointer). An asset that
    /// is not registered is `asset_not_found`. Whether the pointer differs and who may change it
    /// are the rule's to judge before.
    pub fn set_metadata(
        &mut self,
        id: &AssetId,
        metadata: Option<MetadataRef>,
    ) -> Result<(), StateError> {
        self.registered(id)?;
        self.touch_asset(id);
        self.registry_mut()?.record_mut(id)?.metadata = metadata;
        Ok(())
    }

    /// Change the slot of the role `role` of the registered asset `id` with `transition` (one of
    /// the four of [`crate::assets::authority`], called with the sender). The slot is journaled
    /// first; a transition that refuses leaves it as it was.
    pub fn change_authority<R>(
        &mut self,
        id: &AssetId,
        role: AuthorityRole,
        transition: impl FnOnce(&mut AuthoritySlot) -> Result<R, StateError>,
    ) -> Result<R, StateError> {
        self.registered(id)?;
        self.touch_asset(id);
        let slot = self.registry_mut()?.authority_mut(id, role)?;
        transition(slot)
    }

    /// `migrated_out(asset)` grows by `amount`: the exit's counter, after the debit that lowered
    /// `hosted`. No label is held here.
    pub fn record_exited(&mut self, asset: AssetId, amount: Amount) -> Result<(), StateError> {
        self.touch_supply(&asset);
        self.supply.record_exited(asset, amount)
    }

    /// The credit of the asset layer: [`Ledger::credit`] with a balance or a counter past 128 bits
    /// answered as an internal invariant error, never `amount_overflow` (such a credit can only meet
    /// a stored value that is already wrong, and the node stops). A failing call changes nothing and
    /// journals nothing; `credit` itself is not changed.
    pub fn credit_asset(
        &mut self,
        address: Address,
        asset: AssetId,
        amount: Amount,
    ) -> Result<(), StateError> {
        self.credit(address, asset, amount)
            .map_err(|error| match error {
                StateError::AmountOverflow => {
                    StateError::Invariant("a credit of the asset layer would pass 128 bits")
                }
                other => other,
            })
    }

    /// `issued(asset)` grows by `amount`.
    pub fn record_issued(&mut self, asset: AssetId, amount: Amount) -> Result<(), StateError> {
        self.touch_supply(&asset);
        self.supply.record_issued(asset, amount)
    }

    /// `burned(asset)` grows by `amount`.
    pub fn record_burned(&mut self, asset: AssetId, amount: Amount) -> Result<(), StateError> {
        self.touch_supply(&asset);
        self.supply.record_burned(asset, amount)
    }

    /// ROOT's informational subtotals for one block.
    pub fn record_block_subtotals(
        &mut self,
        reward: Amount,
        burned_fees: Amount,
        donations: Amount,
    ) -> Result<(), StateError> {
        self.touch_supply(&AssetId::ROOT);
        self.supply
            .record_block_subtotals(reward, burned_fees, donations)
    }

    /// `hosted(asset)`; an asset that is not registered is an invariant error.
    fn hosted_of(&self, asset: AssetId) -> Result<Amount, StateError> {
        self.supply
            .get(&asset)
            .map(|counters| counters.hosted)
            .ok_or(StateError::Invariant("the asset is not registered"))
    }

    /// Replace the account at `address` by `after` (`None`: it is absent afterwards): the vote
    /// weights follow, the first touch in the innermost scope keeps the before-image, the
    /// repository keeps its indexes. All or nothing: the weights are changed first (their hook
    /// changes nothing when it fails), and put back if the write is refused.
    fn write_account(
        &mut self,
        address: Address,
        after: Option<Account>,
    ) -> Result<(), StateError> {
        let before = self.accounts.get(&address).cloned();
        if before == after {
            return Ok(());
        }
        self.vote_weights
            .account_changed(before.as_ref(), after.as_ref())?;
        self.touch_account(&address);
        let written = match &after {
            Some(account) => self.accounts.put(account.clone()).map(|_| ()),
            None => self.accounts.remove(&address).map(|_| ()),
        };
        if let Err(error) = written {
            self.vote_weights
                .account_changed(after.as_ref(), before.as_ref())?;
            return Err(error);
        }
        Ok(())
    }

    fn touch_account(&mut self, address: &Address) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.capture_account(&self.accounts, address);
        }
    }

    fn touch_validator(&mut self, account: &Address) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.capture_validator(&self.validators, account);
        }
    }

    fn touch_key(&mut self, key: &KeyId) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.capture_key(&self.key_index, key);
        }
    }

    fn touch_name(&mut self, name: &Name) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.capture_name(&self.names, name);
        }
    }

    /// The registry, which a change of one of its records needs.
    fn registry_mut(&mut self) -> Result<&mut AssetRegistry, StateError> {
        self.assets
            .as_mut()
            .ok_or(StateError::Invariant("the asset layer does not exist"))
    }

    /// Fail with `asset_not_found` when `id` is not registered (or the layer does not exist).
    fn registered(&self, id: &AssetId) -> Result<(), StateError> {
        match self.assets.as_ref() {
            Some(registry) if registry.get(id).is_some() => Ok(()),
            Some(_) => Err(crate::assets::refusal::AssetRefusal::AssetNotFound.into()),
            None => Err(StateError::Invariant("the asset layer does not exist")),
        }
    }

    fn touch_escrow(&mut self, id: &EscrowId, asset: &AssetId) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.capture_escrow(self.escrow.as_ref(), id, asset);
        }
    }

    fn touch_layer(&mut self) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.capture_layer(self.assets.is_some());
        }
    }

    fn touch_asset(&mut self, id: &AssetId) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.capture_asset(self.assets.as_ref(), id);
        }
    }

    /// Keep the before-image of the counters of `asset` in the innermost scope, before a change of
    /// them: every writer of the supply names the asset it changes.
    fn touch_supply(&mut self, asset: &AssetId) {
        if let Some(scope) = self.scopes.last_mut() {
            scope.capture_supply(&self.supply, asset);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(byte: u8) -> Address {
        Address::from_bytes([byte; 32])
    }

    #[test]
    fn a_closure_that_changes_a_balance_is_an_invariant_error_and_changes_nothing() {
        let mut ledger = Ledger::new();
        ledger
            .credit(address(1), AssetId::ROOT, Amount::new(5))
            .expect("a credit");
        let before = ledger.clone();
        for target in [address(1), address(2)] {
            let result = ledger.modify_account(target, |account| {
                account.credit(AssetId::ROOT, Amount::new(1))?;
                Ok(())
            });
            assert!(matches!(result, Err(StateError::Invariant(_))));
            assert_eq!(ledger, before);
        }
        let result = ledger.modify_account(address(1), |account| {
            account.debit(AssetId::ROOT, Amount::new(5))?;
            Ok(())
        });
        assert!(matches!(result, Err(StateError::Invariant(_))));
        assert_eq!(ledger, before);
    }
}
