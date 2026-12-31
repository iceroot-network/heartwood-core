//! Undo: what reverting a transaction, a block or a round start needs.
//!
//! Group ID2-G. The design (a 1-3-1 taken in step 0, see the step report): an [`UndoLog`] holds the
//! before-image of every record a scope touched, taken the first time the scope touches it, and
//! restoring it puts each record back exactly, an absent record included. That restores accounts,
//! validator records, key-index entries, name records and the supply counters, and with them the
//! digest, whatever the handlers did, and a revert needs no per-operation code. The ledger takes
//! the images (`Ledger::begin_scope`, `end_scope`); the vote weights are brought back by running
//! their account hook over each restored account.

use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::assets::EscrowId;
use heartwood_crypto::blocks::BlockId;
use heartwood_primitives::{Address, AssetId, KeyId, Name};

use crate::accounts::{Account, AccountRepository, VoteWeights};
use crate::assets::registry::AssetRegistry;
use crate::errors::StateError;
use crate::key_index::{KeyIndex, Membership};
use crate::ledger::Ledger;
use crate::machine::Tip;
use crate::names::{NameRecord, NameRegistry};
use crate::round_state::{MissedSlot, RoundState};
use crate::supply::{SupplyCounters, SupplyLedger};
use crate::validators::{ValidatorRecord, ValidatorSet};

// The undo records of the asset release, one file per milestone's group (step 0 of the asset
// stage wrote them as skeletons; groups 1b, 2b and 4b build them).
pub mod assets;
pub mod escrow;
pub mod swap;

/// The before-images of one scope: for each record touched, what it was (`None`: it was absent).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UndoLog {
    accounts: BTreeMap<Address, Option<Account>>,
    validators: BTreeMap<Address, Option<ValidatorRecord>>,
    memberships: BTreeMap<KeyId, Option<BTreeSet<Membership>>>,
    names: BTreeMap<Name, Option<NameRecord>>,
    supply: SupplyImage,
    assets: assets::AssetImages,
    escrow: escrow::EscrowImages,
}

/// The before-image of the supply counters a scope touched.
///
/// A scope keeps the counters of the assets it touched and no others: the cost of a transaction does
/// not depend on how many assets exist. Restoring it puts each touched counter row back, or takes it
/// out when the asset was not registered when the scope began (an asset registered in the scope).
/// That equals putting back a copy of the whole supply taken at the scope's first touch, because
/// every change of a counter is preceded by a touch of the same asset (`Ledger`'s seven supply
/// writers), so an asset the scope did not touch has the value it had when the scope began.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum SupplyImage {
    /// The scope touched no counter.
    #[default]
    None,
    /// The counters of the assets the scope touched, ascending by asset id (`None`: the asset was
    /// not registered). Never empty.
    Counters(BTreeMap<AssetId, Option<SupplyCounters>>),
    /// The whole supply as it was when the scope began: a stored record of form 1 of an asset
    /// chain (a record written before the counters-only form), read back and written back as it
    /// is. No live scope holds one.
    Full(SupplyLedger),
}

impl SupplyImage {
    /// Whether the scope touched the supply.
    pub(crate) fn is_some(&self) -> bool {
        !matches!(self, SupplyImage::None)
    }

    /// What this image holds that `child`, a scope nested in this one, held and this does not:
    /// the older image of each asset stays. A whole-supply image is older than anything a child
    /// could add and stays as it is.
    fn absorb(&mut self, child: &SupplyImage) {
        match (&mut *self, child) {
            (SupplyImage::None, _) => *self = child.clone(),
            (SupplyImage::Counters(into), SupplyImage::Counters(from)) => absorb_map(into, from),
            (SupplyImage::Counters(_), SupplyImage::Full(_) | SupplyImage::None)
            | (SupplyImage::Full(_), _) => {}
        }
    }
}

/// What reverting one transaction needs.
pub type TxUndo = UndoLog;

/// Put `image` under `key`, or take the key out when the image is `None`: the restore of one record.
pub(crate) fn set_or_remove<K: Ord, V>(map: &mut BTreeMap<K, V>, key: K, image: Option<V>) {
    match image {
        Some(value) => {
            map.insert(key, value);
        }
        None => {
            map.remove(&key);
        }
    }
}

/// The images of `from` for the keys `into` has none of yet.
fn absorb_map<K: Ord + Clone, V: Clone>(into: &mut BTreeMap<K, V>, from: &BTreeMap<K, V>) {
    for (key, image) in from {
        into.entry(key.clone()).or_insert_with(|| image.clone());
    }
}

impl UndoLog {
    /// An empty log.
    pub fn new() -> UndoLog {
        UndoLog::default()
    }

    /// Whether the scope touched nothing.
    pub fn is_empty(&self) -> bool {
        self.accounts.is_empty()
            && self.validators.is_empty()
            && self.memberships.is_empty()
            && self.names.is_empty()
            && !self.supply.is_some()
            && self.assets.is_empty()
            && self.escrow.is_empty()
    }

    /// The accounts the scope touched, ascending: the ledger runs the vote-weight hook over them
    /// after a restore.
    pub fn touched_accounts(&self) -> impl Iterator<Item = &Address> {
        self.accounts.keys()
    }

    /// The validators whose records the scope touched, ascending.
    pub fn touched_validators(&self) -> impl Iterator<Item = &Address> {
        self.validators.keys()
    }

    /// The keys whose membership sets the scope touched, ascending.
    pub fn touched_keys(&self) -> impl Iterator<Item = &KeyId> {
        self.memberships.keys()
    }

    /// The names whose records the scope touched, ascending.
    pub fn touched_names(&self) -> impl Iterator<Item = &Name> {
        self.names.keys()
    }

    /// The images of the asset layer: its presence and the records of the assets touched.
    pub fn asset_images(&self) -> &assets::AssetImages {
        &self.assets
    }

    /// The assets the scope registered: those that had no record when it first touched them.
    pub fn created_assets(&self) -> impl Iterator<Item = AssetId> {
        (self.assets.records.iter()).filter_map(|(id, image)| image.is_none().then_some(*id))
    }

    /// The images of the escrow: its presence, the entries and the totals touched.
    pub fn escrow_images(&self) -> &escrow::EscrowImages {
        &self.escrow
    }

    /// Keep whether the escrow exists, if the scope has not touched it yet.
    pub fn capture_escrow_layer(&mut self, exists: bool) {
        self.escrow.layer.get_or_insert(exists);
    }

    /// Keep the images of the escrow entry `id` and of the total of `asset` (and whether the escrow
    /// exists) if not yet touched.
    pub fn capture_escrow(
        &mut self,
        escrow: Option<&crate::escrow::Escrow>,
        id: &EscrowId,
        asset: &AssetId,
    ) {
        self.escrow.layer.get_or_insert(escrow.is_some());
        self.escrow
            .entries
            .entry(*id)
            .or_insert_with(|| escrow.and_then(|escrow| escrow.get(id)).copied());
        self.escrow.totals.entry(*asset).or_insert_with(|| {
            escrow
                .map(|escrow| escrow.total(asset))
                .filter(|total| *total > 0)
        });
    }

    /// Keep whether the asset layer exists, if the scope has not touched it yet.
    pub fn capture_layer(&mut self, exists: bool) {
        self.assets.layer.get_or_insert(exists);
    }

    /// Keep the image of the record of the asset `id` (and whether the layer exists) if not yet
    /// touched.
    pub fn capture_asset(&mut self, registry: Option<&AssetRegistry>, id: &AssetId) {
        self.assets.layer.get_or_insert(registry.is_some());
        self.assets
            .records
            .entry(*id)
            .or_insert_with(|| registry.and_then(|registry| registry.get(id)).cloned());
    }

    /// Keep the image of the account at `address` if the scope has not touched it yet.
    pub fn capture_account(&mut self, accounts: &AccountRepository, address: &Address) {
        self.accounts
            .entry(*address)
            .or_insert_with(|| accounts.get(address).cloned());
    }

    /// Keep the image of the validator record of `account` if not yet touched.
    pub fn capture_validator(&mut self, validators: &ValidatorSet, account: &Address) {
        self.validators
            .entry(*account)
            .or_insert_with(|| validators.get(account).cloned());
    }

    /// Keep the image of the memberships of `key` if not yet touched.
    pub fn capture_key(&mut self, index: &KeyIndex, key: &KeyId) {
        self.memberships
            .entry(*key)
            .or_insert_with(|| index.memberships(key).cloned());
    }

    /// Keep the image of the record of `name` if not yet touched.
    pub fn capture_name(&mut self, names: &NameRegistry, name: &Name) {
        self.names
            .entry(name.clone())
            .or_insert_with(|| names.get(name).cloned());
    }

    /// Keep the image of the counters of `asset` if not yet touched (`None`: it is not registered).
    pub fn capture_supply(&mut self, supply: &SupplyLedger, asset: &AssetId) {
        match &mut self.supply {
            SupplyImage::None => {
                self.supply =
                    SupplyImage::Counters(BTreeMap::from([(*asset, supply.get(asset).copied())]));
            }
            SupplyImage::Counters(images) => {
                images
                    .entry(*asset)
                    .or_insert_with(|| supply.get(asset).copied());
            }
            SupplyImage::Full(_) => {}
        }
    }

    /// Take over the images of `child`, a scope that was nested in this one, for the records this
    /// log has no image of yet. The images this log holds are older and stay: restoring this log
    /// then returns every record to its state when this scope began.
    pub fn absorb(&mut self, child: &UndoLog) {
        absorb_map(&mut self.accounts, &child.accounts);
        absorb_map(&mut self.validators, &child.validators);
        absorb_map(&mut self.memberships, &child.memberships);
        absorb_map(&mut self.names, &child.names);
        self.supply.absorb(&child.supply);
        if self.assets.layer.is_none() {
            self.assets.layer = child.assets.layer;
        }
        absorb_map(&mut self.assets.records, &child.assets.records);
        if self.escrow.layer.is_none() {
            self.escrow.layer = child.escrow.layer;
        }
        absorb_map(&mut self.escrow.entries, &child.escrow.entries);
        absorb_map(&mut self.escrow.totals, &child.escrow.totals);
    }

    /// The logs of scopes that were closed one after the other, `logs` from the first, as one log:
    /// of each record the image of the first scope that touched it. Restoring it gives the same
    /// records as restoring `logs` from the last. Empty when `logs` is.
    pub fn joined(logs: Vec<UndoLog>) -> UndoLog {
        let mut logs = logs.into_iter();
        let mut joined = logs.next().unwrap_or_default();
        for log in logs {
            joined.absorb(&log);
        }
        joined
    }

    /// The number of records the log holds an image of: the measure the journal's memory budget
    /// counts in. The before-image of an account shares its authentication record, so cloning one
    /// is cheap and the count of records, not their bytes, is what grows.
    pub fn record_count(&self) -> usize {
        self.accounts
            .len()
            .saturating_add(self.validators.len())
            .saturating_add(self.memberships.len())
            .saturating_add(self.names.len())
            .saturating_add(match &self.supply {
                SupplyImage::None => 0,
                SupplyImage::Counters(images) => images.len(),
                SupplyImage::Full(_) => 1,
            })
            .saturating_add(self.assets.records.len())
            .saturating_add(usize::from(self.assets.layer.is_some()))
            .saturating_add(self.escrow.entries.len())
            .saturating_add(self.escrow.totals.len())
            .saturating_add(usize::from(self.escrow.layer.is_some()))
    }

    /// The images of the accounts, ascending by address (`None`: the account was absent).
    pub(crate) fn account_images(&self) -> &BTreeMap<Address, Option<Account>> {
        &self.accounts
    }

    /// The images of the validator records, ascending by account.
    pub(crate) fn validator_images(&self) -> &BTreeMap<Address, Option<ValidatorRecord>> {
        &self.validators
    }

    /// The images of the membership sets, ascending by key id.
    pub(crate) fn membership_images(&self) -> &BTreeMap<KeyId, Option<BTreeSet<Membership>>> {
        &self.memberships
    }

    /// The images of the name records, ascending by name.
    pub(crate) fn name_images(&self) -> &BTreeMap<Name, Option<NameRecord>> {
        &self.names
    }

    /// The image of the supply counters, when the scope touched them.
    pub(crate) fn supply_images(&self) -> &SupplyImage {
        &self.supply
    }

    /// A log made of images read back from a store.
    pub(crate) fn from_images(
        accounts: BTreeMap<Address, Option<Account>>,
        validators: BTreeMap<Address, Option<ValidatorRecord>>,
        memberships: BTreeMap<KeyId, Option<BTreeSet<Membership>>>,
        names: BTreeMap<Name, Option<NameRecord>>,
        supply: SupplyImage,
    ) -> UndoLog {
        UndoLog {
            accounts,
            validators,
            memberships,
            names,
            supply,
            assets: assets::AssetImages::default(),
            escrow: escrow::EscrowImages::default(),
        }
    }

    /// The same log with a whole-supply image of ROOT alone read as the counters of ROOT, which is
    /// the form a live log of a block before the asset layer holds (any other image is kept).
    pub(crate) fn with_root_only_supply(mut self) -> UndoLog {
        let root = match &self.supply {
            SupplyImage::Full(full) if full.len() == 1 => full.get(&AssetId::ROOT).copied(),
            _ => None,
        };
        if let Some(root) = root {
            self.supply = SupplyImage::Counters(BTreeMap::from([(AssetId::ROOT, Some(root))]));
        }
        self
    }

    /// The same log with the supply image `image` (the oracle of the supply tests).
    #[cfg(test)]
    pub(crate) fn with_supply_image(mut self, image: SupplyImage) -> UndoLog {
        self.supply = image;
        self
    }

    /// The same log with the asset layer's images `assets` (read back from a store), and the
    /// counters it touched when the record held them in its layer part (form 2).
    pub(crate) fn with_layer_images(
        mut self,
        assets: assets::AssetImages,
        escrow: escrow::EscrowImages,
        supply: Option<BTreeMap<AssetId, Option<SupplyCounters>>>,
    ) -> UndoLog {
        self.assets = assets;
        self.escrow = escrow;
        if let Some(images) = supply {
            self.supply = SupplyImage::Counters(images);
        }
        self
    }

    /// Put every record back as it was and bring the vote weights in step.
    ///
    /// Each image goes back exactly, an absent record included: an account through
    /// `AccountRepository::put` or `remove`, which keep the repository's indexes (by name, by
    /// validator flag) in step, a validator record, a membership set, a name record and the supply
    /// counters. The vote weights are not an image: they are brought back by running the weights'
    /// account hook over every restored account, from the account as it is to the account as it
    /// was. The ledger is then as it was before the scope, so its digest is.
    ///
    /// Only the accounts (the repository's indexes, the weights' hook) can fail to be put back;
    /// the other records are plain writes. The restore does not stop at the first account that
    /// cannot be put back; it returns the first error after the last was tried. A ledger that
    /// failed to restore is broken (the machine stops the node and never carries on from it), and
    /// the agreement of the validators, the names and the key index with the accounts is the
    /// state's own check, not the restore's. It leaves the ledger's open scopes alone.
    pub fn restore(&self, ledger: &mut Ledger) -> Result<(), StateError> {
        let mut first_error: Option<StateError> = None;
        let parts = ledger.parts_mut();
        let mut note = |result: Result<(), StateError>| {
            if let Err(error) = result {
                first_error.get_or_insert(error);
            }
        };
        note(restore_accounts(
            parts.accounts,
            parts.vote_weights,
            &self.accounts,
        ));
        for (account, image) in &self.validators {
            match image {
                Some(record) => {
                    parts.validators.put(record.clone());
                }
                None => {
                    parts.validators.remove(account);
                }
            }
        }
        for (key, image) in &self.memberships {
            parts.key_index.restore(*key, image.clone());
        }
        for (name, image) in &self.names {
            parts.names.set(name.clone(), image.clone());
        }
        match &self.supply {
            SupplyImage::None => {}
            SupplyImage::Counters(images) => {
                for (asset, image) in images {
                    parts.supply.restore_counters(*asset, *image);
                }
            }
            SupplyImage::Full(image) => *parts.supply = image.clone(),
        }
        note(assets::revert_asset_undo(ledger, &self.assets));
        note(escrow::revert_escrow_undo(ledger, &self.escrow));
        match first_error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}

/// Put the accounts back to their images and run the weights' hook for each, from the account as
/// it is now to the account as it was.
///
/// The accounts are cleared first and written second: a name that moved between two touched
/// accounts is held by one of them at every moment, which writing the images one by one in address
/// order would not keep (the repository refuses a name with two holders). A failure of the hook
/// for one account does not keep the others from being put back; the first failure is returned
/// when every account has been tried.
fn restore_accounts(
    accounts: &mut AccountRepository,
    vote_weights: &mut VoteWeights,
    images: &BTreeMap<Address, Option<Account>>,
) -> Result<(), StateError> {
    let mut first_error: Option<StateError> = None;
    for (address, image) in images {
        let current = accounts.get(address);
        if let Err(error) = vote_weights.account_changed(current, image.as_ref()) {
            first_error.get_or_insert(error);
        }
    }
    for address in images.keys() {
        if let Err(error) = accounts.remove(address) {
            first_error.get_or_insert(error);
        }
    }
    for account in images.values().flatten() {
        if let Err(error) = accounts.put(account.clone()) {
            first_error.get_or_insert(error);
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// The approximate bytes of one record of an image, by kind: a fixed weight each (an account
/// carries its balances and authentication record, a validator record its keys, a supply image
/// every asset's counters). The journal's byte budget counts in these; they are estimates, not a
/// measurement, and they only decide when the oldest records go. A record larger than its weight
/// (an account with a long authentication record, a long name) takes more memory than counted, so
/// the byte budget is a soft bound; the journal's record-count limit holds regardless.
const ACCOUNT_BYTES: usize = 512;
const VALIDATOR_BYTES: usize = 1_024;
const MEMBERSHIP_BYTES: usize = 128;
const NAME_BYTES: usize = 128;
/// The weight of each counter row of a supply image (the asset id, four 128-bit counters and ROOT's
/// optional subtotals, about 160 bytes with the map's nodes): an image of touched counters weighs
/// `rows x SUPPLY_COUNTER_BYTES`, so it grows with the counters it holds and not with the assets
/// that exist; a whole-supply image read back from a stored record of form 1 weighs
/// `max(SUPPLY_BYTES, rows x SUPPLY_COUNTER_BYTES)`.
const SUPPLY_BYTES: usize = 1_024;
const SUPPLY_COUNTER_BYTES: usize = 160;
const ASSET_BYTES: usize = 512;
const ESCROW_BYTES: usize = 160;
/// What a block's undo record takes besides its images: the round before it and the framing.
const UNDO_BASE_BYTES: usize = 512;

impl UndoLog {
    /// The approximate bytes of the images the log holds (see the fixed weights above).
    pub fn approx_bytes(&self) -> usize {
        self.accounts
            .len()
            .saturating_mul(ACCOUNT_BYTES)
            .saturating_add(self.validators.len().saturating_mul(VALIDATOR_BYTES))
            .saturating_add(self.memberships.len().saturating_mul(MEMBERSHIP_BYTES))
            .saturating_add(self.names.len().saturating_mul(NAME_BYTES))
            .saturating_add(match &self.supply {
                SupplyImage::None => 0,
                SupplyImage::Counters(images) => images.len().saturating_mul(SUPPLY_COUNTER_BYTES),
                SupplyImage::Full(supply) => {
                    SUPPLY_BYTES.max(supply.len().saturating_mul(SUPPLY_COUNTER_BYTES))
                }
            })
            .saturating_add(self.assets.records.len().saturating_mul(ASSET_BYTES))
            .saturating_add(self.escrow.entries.len().saturating_mul(ESCROW_BYTES))
    }
}

/// The chain position and round before a block, kept with its undo so that a revert returns to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockUndo {
    /// The undo of the transactions, joined into one log ([`UndoLog::joined`]; none for a block
    /// without a transaction), which holds each record's image once. In a block that runs a one-shot
    /// migration, the migration's undo is a log of its own, placed first, and in a block that opens a
    /// round counted by slot the round start's undo is one more, placed before that (`round_start` is
    /// `None` there: the revert restores the logs from the last, so the round start is taken back
    /// last). A record stored by a release before 0.2.3 holds one log for each transaction. The list
    /// is read as a whole, never paired with the transactions by index.
    pub transactions: Vec<TxUndo>,
    /// The undo of the block's payout and counters.
    pub payout: UndoLog,
    /// The undo of the round start the block caused at its end, if it ended a round counted by
    /// height. A block that opens a round counted by slot has none here: its round start is the
    /// first of `transactions`.
    pub round_start: Option<UndoLog>,
    /// The round before the block.
    pub round: RoundState,
    /// The missed slots before the block.
    pub missed: Vec<MissedSlot>,
    /// The tip before the block.
    pub tip: Tip,
    /// The id of the block this record belongs to.
    pub block: BlockId,
    /// The tally part, on a chain whose milestone values set `finality.fieldsFrom`: `Some` exactly
    /// for a block at or above the lift (`docs/spec/state.md`).
    pub tally: Option<crate::tally_glue::BlockTallyUndo>,
    /// The rules part of a block of a chain that enforces finality (`docs/spec/state.md`, "The
    /// undo record of a block: the rules part"): what the block changed in the rules state, kept in
    /// the stored record too. `None` on every other chain.
    pub rules: Option<crate::finality::RulesUndoPart>,
    /// Whether the asset layer existed after the block (the block is at or above the one at which
    /// the layer came into being): the stored record then ends with the layer part, the images of
    /// the asset layer of each of its logs, and the reader expects it exactly then.
    pub layers: bool,
}

impl BlockUndo {
    /// The approximate bytes the record takes in memory: the images of its transactions, payout
    /// and round start, the round and the missed slots before it. The journal's byte budget counts
    /// in this.
    pub fn approx_bytes(&self) -> usize {
        let transactions = self
            .transactions
            .iter()
            .fold(0_usize, |sum, log| sum.saturating_add(log.approx_bytes()));
        let seats = self
            .round
            .order()
            .len()
            .saturating_mul(2)
            .saturating_mul(std::mem::size_of::<Address>());
        UNDO_BASE_BYTES
            .saturating_add(transactions)
            .saturating_add(self.payout.approx_bytes())
            .saturating_add(self.round_start.as_ref().map_or(0, UndoLog::approx_bytes))
            .saturating_add(seats)
            .saturating_add(
                self.missed
                    .len()
                    .saturating_mul(std::mem::size_of::<MissedSlot>()),
            )
            .saturating_add(self.tally.as_ref().map_or(0, |part| part.encoded_len()))
    }
}

#[cfg(test)]
#[allow(clippy::arithmetic_side_effects)]
mod tests {
    use super::*;
    use crate::testkit::{Rng, address, name, random_parts};
    use heartwood_primitives::{Amount, AssetId};

    fn account_with_name(byte: u8, text: Option<&str>, balance: u128) -> Account {
        let mut account = Account::empty(address(byte));
        account.set_nonce(1);
        account.set_name(text.map(name));
        account
            .credit(AssetId::ROOT, Amount::new(balance))
            .expect("credit");
        account
    }

    #[test]
    fn a_log_counts_its_images_and_a_nested_scope_hands_over_only_what_the_parent_lacks() {
        let mut ledger = Ledger::new();
        ledger
            .parts_mut()
            .accounts
            .put(account_with_name(1, None, 5))
            .expect("put");
        let mut outer = UndoLog::new();
        assert_eq!(outer.record_count(), 0);
        outer.capture_account(ledger.accounts(), &address(1));
        outer.capture_supply(ledger.supply(), &AssetId::ROOT);
        assert_eq!(outer.record_count(), 2);

        // The account changes, then a nested scope touches it and a second account.
        ledger
            .parts_mut()
            .accounts
            .put(account_with_name(1, None, 99))
            .expect("put");
        let mut inner = UndoLog::new();
        inner.capture_account(ledger.accounts(), &address(1));
        inner.capture_account(ledger.accounts(), &address(2));
        outer.absorb(&inner);
        assert_eq!(outer.record_count(), 3);
        let mut now = ledger.clone();
        outer.restore(&mut now).expect("restore");
        let held = now
            .account(&address(1))
            .map(|a| a.balance(AssetId::ROOT).units());
        assert_eq!(held, Some(5), "the older image won");
        assert!(now.account(&address(2)).is_none());
    }

    #[test]
    fn a_name_that_moved_between_two_touched_accounts_goes_back_to_its_holder() {
        // The account at the lower address holds the name before; the scope moves it to the higher
        // one. Writing the images one by one in address order would give the name two holders.
        let mut ledger = Ledger::new();
        {
            let parts = ledger.parts_mut();
            parts
                .accounts
                .put(account_with_name(1, Some("alice"), 5))
                .expect("put");
            parts
                .accounts
                .put(account_with_name(2, None, 5))
                .expect("put");
        }
        let before = ledger.clone();
        let mut log = UndoLog::new();
        log.capture_account(ledger.accounts(), &address(1));
        log.capture_account(ledger.accounts(), &address(2));
        {
            let parts = ledger.parts_mut();
            parts
                .accounts
                .put(account_with_name(1, None, 5))
                .expect("put");
            parts
                .accounts
                .put(account_with_name(2, Some("alice"), 5))
                .expect("put");
        }
        assert_ne!(ledger, before);
        log.restore(&mut ledger).expect("restore");
        assert_eq!(ledger, before);
        assert_eq!(
            ledger.accounts().holder_of_name(&name("alice")),
            Some(&address(1))
        );
    }

    #[test]
    fn the_vote_weights_come_back_with_the_accounts() {
        let mut rng = Rng::new(31);
        // A state with voters: search for a seed that has some.
        let mut parts = loop {
            let parts = random_parts(&mut rng, 12);
            if parts.ledger.vote_weights().iter().next().is_some() {
                break parts;
            }
        };
        let before = parts.ledger.clone();
        let voters: Vec<Address> = parts
            .ledger
            .accounts()
            .iter()
            .filter(|(_, a)| a.vote().is_some())
            .map(|(address, _)| *address)
            .collect();
        let mut log = UndoLog::new();
        for voter in &voters {
            log.capture_account(parts.ledger.accounts(), voter);
            let parts_mut = parts.ledger.parts_mut();
            let old = parts_mut.accounts.get(voter).cloned();
            let mut changed = old.clone().expect("a voter");
            changed
                .credit(AssetId::ROOT, Amount::new(1_000_003))
                .expect("credit");
            parts_mut
                .vote_weights
                .account_changed(old.as_ref(), Some(&changed))
                .expect("hook");
            parts_mut.accounts.put(changed).expect("put");
        }
        assert_ne!(parts.ledger.vote_weights(), before.vote_weights());
        log.restore(&mut parts.ledger).expect("restore");
        assert_eq!(parts.ledger.vote_weights(), before.vote_weights());
        assert_eq!(parts.ledger, before);
    }
}
