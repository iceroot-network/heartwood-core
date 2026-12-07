//! The supply counters and the conservation rule (`docs/spec/economics.md`, Supply counters;
//! `state.md`, Supply counters and conservation).
//!
//! Group ID2-B. Per asset the state keeps `issued`, `burned`, `migrated_out` and `hosted` as
//! unsigned 128-bit integers; ROOT also keeps `block_rewards`, `burned_fees` and `donations`,
//! informational subtotals that no rule reads. `hosted` is accumulated from the credits and debits
//! of every block, independently of the other counters, so that the conservation rule compares two
//! separate accountings: after every block `hosted = issued − burned − migrated_out` for every
//! asset, and a violation stops the node (`conservation_violation`). The supply that the vote
//! threshold reads is `S = issued(ROOT) − burned(ROOT)` ([`SupplyLedger::root_supply`]).
use std::collections::BTreeMap;

use heartwood_primitives::{Amount, AssetId};

use crate::accounts::AccountRepository;
use crate::errors::{ConservationError, StateError};
use crate::ledger::Ledger;

/// ROOT's informational subtotals: no rule reads them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RootCounters {
    /// The sum of all blocks' `reward`; a part of `issued`.
    pub block_rewards: Amount,
    /// The sum of all blocks' `burned_fees`; a part of `burned`.
    pub burned_fees: Amount,
    /// The sum of all donation payouts; a part of `block_rewards`.
    pub donations: Amount,
}

/// The counters of one asset.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SupplyCounters {
    /// Units that exist because of issuance.
    pub issued: Amount,
    /// Units destroyed.
    pub burned: Amount,
    /// Units that left for another chain by an exit; 0 for ROOT.
    pub migrated_out: Amount,
    /// Units held on this chain now: the balances plus the units in open locks.
    pub hosted: Amount,
    /// ROOT's subtotals; `None` for every other asset.
    pub root: Option<RootCounters>,
}

impl SupplyCounters {
    /// `issued − burned − migrated_out`, or `None` when burned and exited units exceed the issued.
    pub fn expected_hosted(&self) -> Option<Amount> {
        self.issued
            .checked_sub(self.burned)
            .and_then(|rest| rest.checked_sub(self.migrated_out))
    }
}

/// The counters of every registered asset (only ROOT at the start), ascending by asset id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupplyLedger {
    assets: BTreeMap<AssetId, SupplyCounters>,
}

impl Default for SupplyLedger {
    fn default() -> SupplyLedger {
        SupplyLedger::new()
    }
}

impl SupplyLedger {
    /// The ledger before the genesis block: ROOT registered with every counter 0.
    pub fn new() -> SupplyLedger {
        let root = SupplyCounters {
            root: Some(RootCounters::default()),
            ..SupplyCounters::default()
        };
        SupplyLedger {
            assets: BTreeMap::from([(AssetId::ROOT, root)]),
        }
    }

    /// The counters of `asset`, if it is registered.
    pub fn get(&self, asset: &AssetId) -> Option<&SupplyCounters> {
        self.assets.get(asset)
    }

    /// The number of registered assets (ROOT included).
    pub fn len(&self) -> usize {
        self.assets.len()
    }

    /// Whether no asset is registered (never so for a ledger that holds ROOT).
    pub fn is_empty(&self) -> bool {
        self.assets.is_empty()
    }

    /// The registered assets with their counters, ascending by asset id.
    pub fn iter(&self) -> impl Iterator<Item = (&AssetId, &SupplyCounters)> {
        self.assets.iter()
    }

    /// `S = issued(ROOT) − burned(ROOT)`, the supply that the vote threshold reads.
    pub fn root_supply(&self) -> Result<Amount, StateError> {
        let root = self
            .assets
            .get(&AssetId::ROOT)
            .ok_or(StateError::Invariant("ROOT is not registered"))?;
        root.issued
            .checked_sub(root.burned)
            .ok_or(StateError::Invariant("ROOT burned exceeds issued"))
    }

    /// The ledger of these counters, as a store or a replay read them back. ROOT must be present
    /// and carry its subtotals; no other asset may; an asset must not repeat. The conservation
    /// rule is not checked here ([`check_conservation`] does it at a height).
    pub fn from_counters(
        counters: impl IntoIterator<Item = (AssetId, SupplyCounters)>,
    ) -> Result<SupplyLedger, StateError> {
        let mut assets = BTreeMap::new();
        for (asset, counter) in counters {
            if counter.root.is_some() != (asset == AssetId::ROOT) {
                return Err(StateError::Invariant(
                    "only ROOT carries the informational subtotals",
                ));
            }
            if assets.insert(asset, counter).is_some() {
                return Err(StateError::Invariant("an asset is listed twice"));
            }
        }
        if !assets.contains_key(&AssetId::ROOT) {
            return Err(StateError::Invariant("ROOT is not registered"));
        }
        Ok(SupplyLedger { assets })
    }

    /// Register a native asset with every counter 0 (the creation of an asset). ROOT, and an asset
    /// that is registered, are invariant errors: the registry refuses them first.
    pub fn register_native(&mut self, asset: AssetId) -> Result<(), StateError> {
        if asset.is_root() || self.assets.contains_key(&asset) {
            return Err(StateError::Invariant(
                "a native asset is registered in the supply twice",
            ));
        }
        self.assets.insert(asset, SupplyCounters::default());
        Ok(())
    }

    /// `migrated_out(asset)` grows by `amount` (an `ASSET_EXIT`; the debit lowers `hosted`). A sum
    /// past 128 bits is `amount_overflow` and changes nothing.
    pub fn record_exited(&mut self, asset: AssetId, amount: Amount) -> Result<(), StateError> {
        self.bump(asset, amount, |counters| &mut counters.migrated_out)
    }

    /// Put the counters of `asset` back to `image`, or take the row out when the asset was not
    /// registered (`None`): the restore of one counter row of an undo image. ROOT is always
    /// registered, so an image without it changes nothing.
    pub(crate) fn restore_counters(&mut self, asset: AssetId, image: Option<SupplyCounters>) {
        match image {
            Some(counters) => {
                self.assets.insert(asset, counters);
            }
            None if !asset.is_root() => {
                self.assets.remove(&asset);
            }
            None => {}
        }
    }

    fn counters_mut(&mut self, asset: AssetId) -> Result<&mut SupplyCounters, StateError> {
        self.assets
            .get_mut(&asset)
            .ok_or(StateError::Invariant("the asset is not registered"))
    }

    /// The counter that `field` selects grows by `amount`; a sum past 128 bits is
    /// `amount_overflow` and changes nothing.
    fn bump(
        &mut self,
        asset: AssetId,
        amount: Amount,
        field: impl FnOnce(&mut SupplyCounters) -> &mut Amount,
    ) -> Result<(), StateError> {
        let counter = field(self.counters_mut(asset)?);
        *counter = counter.checked_add(amount)?;
        Ok(())
    }

    /// `issued(asset)` grows by `amount` (the genesis issuance, a block's reward). A sum past 128
    /// bits is `amount_overflow` and changes nothing.
    pub fn record_issued(&mut self, asset: AssetId, amount: Amount) -> Result<(), StateError> {
        self.bump(asset, amount, |counters| &mut counters.issued)
    }

    /// `burned(asset)` grows by `amount` (a `BURN`, a block's burned fees). A sum past 128 bits is
    /// `amount_overflow` and changes nothing. Whether more was burned than issued is the
    /// conservation rule's to find, at the end of the block.
    pub fn record_burned(&mut self, asset: AssetId, amount: Amount) -> Result<(), StateError> {
        self.bump(asset, amount, |counters| &mut counters.burned)
    }

    /// `hosted(asset)` grows by a credit.
    pub fn record_credit(&mut self, asset: AssetId, amount: Amount) -> Result<(), StateError> {
        let counters = self.counters_mut(asset)?;
        counters.hosted = counters.hosted.checked_add(amount)?;
        Ok(())
    }

    /// `hosted(asset)` shrinks by a debit. A debit past `hosted` cannot follow from balances that
    /// sum to `hosted`; it is an invariant error and changes nothing.
    pub fn record_debit(&mut self, asset: AssetId, amount: Amount) -> Result<(), StateError> {
        let counters = self.counters_mut(asset)?;
        counters.hosted = counters
            .hosted
            .checked_sub(amount)
            .ok_or(StateError::Invariant("a debit is larger than hosted"))?;
        Ok(())
    }

    /// ROOT's subtotals for one block: `block_rewards += reward`, `burned_fees += burned_fees`,
    /// `donations += donations`. The rule counters (`issued`, `burned`) are recorded separately.
    /// All three sums are made before any is stored, so an overflow changes nothing.
    pub fn record_block_subtotals(
        &mut self,
        reward: Amount,
        burned_fees: Amount,
        donations: Amount,
    ) -> Result<(), StateError> {
        let root = self
            .counters_mut(AssetId::ROOT)?
            .root
            .as_mut()
            .ok_or(StateError::Invariant("ROOT carries no subtotals"))?;
        let block_rewards = root.block_rewards.checked_add(reward)?;
        let burned = root.burned_fees.checked_add(burned_fees)?;
        let paid = root.donations.checked_add(donations)?;
        *root = RootCounters {
            block_rewards,
            burned_fees: burned,
            donations: paid,
        };
        Ok(())
    }

    /// The informational subtotals against the counters they are parts of: block rewards are a part
    /// of `issued`, burned fees a part of `burned`, donations a part of block rewards. No rule reads
    /// them; tests and a records import compare them.
    pub fn check_subtotals(&self) -> Result<(), StateError> {
        let root = self
            .assets
            .get(&AssetId::ROOT)
            .ok_or(StateError::Invariant("ROOT is not registered"))?;
        let subtotals = root
            .root
            .ok_or(StateError::Invariant("ROOT carries no subtotals"))?;
        if subtotals.block_rewards > root.issued {
            return Err(StateError::Invariant("block rewards exceed issued"));
        }
        if subtotals.burned_fees > root.burned {
            return Err(StateError::Invariant("burned fees exceed burned"));
        }
        if subtotals.donations > subtotals.block_rewards {
            return Err(StateError::Invariant("donations exceed block rewards"));
        }
        Ok(())
    }
}

/// The conservation rule: `hosted = issued − burned − migrated_out` for every registered asset.
/// `height` is the block just applied, named in the [`ConservationError`] (inside
/// [`StateError::Conservation`]) that stops the node. The first asset, ascending by id, that
/// fails is the one named; `expected` is `None` when burned and exited units exceed the issued.
pub fn check_conservation(supply: &SupplyLedger, height: u32) -> Result<(), StateError> {
    for (asset, counters) in supply.iter() {
        let expected = counters.expected_hosted();
        if expected != Some(counters.hosted) {
            return Err(StateError::Conservation(ConservationError {
                asset: *asset,
                height,
                hosted: counters.hosted,
                expected,
            }));
        }
    }
    Ok(())
}

/// The sum of the account balances of every asset; the first asset whose sum passes 128 bits is
/// the error.
fn balance_sums(accounts: &AccountRepository) -> Result<BTreeMap<AssetId, Amount>, AssetId> {
    let mut sums: BTreeMap<AssetId, Amount> = BTreeMap::new();
    for (_, account) in accounts.iter() {
        for (asset, balance) in account.balances() {
            let sum = sums.entry(*asset).or_insert(Amount::ZERO);
            *sum = sum.checked_add(*balance).map_err(|_| *asset)?;
        }
    }
    Ok(sums)
}

/// The independent accounting: for every asset, the sum of the account balances equals `hosted`
/// (open locks come with the asset stage). A balance in an asset that is not registered is a
/// violation too. Compared in tests, after a replay and when stored records are imported.
pub fn check_hosted_matches_balances(
    accounts: &AccountRepository,
    supply: &SupplyLedger,
) -> Result<(), StateError> {
    let sums = balance_sums(accounts)
        .map_err(|_| StateError::Invariant("the balances of an asset overflow 128 bits"))?;
    for asset in sums.keys() {
        if supply.get(asset).is_none() {
            return Err(StateError::Invariant(
                "an account holds an asset that is not registered",
            ));
        }
    }
    for (asset, counters) in supply.iter() {
        let held = sums.get(asset).copied().unwrap_or(Amount::ZERO);
        if held != counters.hosted {
            return Err(StateError::Invariant(
                "the balances do not sum to the hosted counter",
            ));
        }
    }
    Ok(())
}

/// The supply invariant of `assets.md` section 9.2, for every registered asset X, after the block
/// at `height`:
///
/// 1. the balances of X plus the escrow total of X equal `hosted(X)`;
/// 2. `hosted(X) = issued(X) - burned(X) - migrated_out(X)`;
/// 3. the escrow total of X equals the sum of the open entries of X (the escrow keeps the total and
///    the entries apart, and [`crate::escrow::Escrow::check_totals`] compares them).
///
/// Every sum is a checked `u128` sum, and an overflow is a violation like any other. The first
/// violation, asset by asset ascending, stops the node: it names the asset and the height
/// ([`ConservationError`], `conservation_violation`). Counters are checked on every chain. The
/// recount of the balances (1) and the escrow terms are read only once the asset layer exists, so
/// a chain without it does exactly the work of the release before.
pub fn check_supply(ledger: &Ledger, height: u32) -> Result<(), StateError> {
    check_conservation(ledger.supply(), height)?;
    check_held(ledger, height)
}

/// The violation of the asset `asset`, with the counter and the sum that disagree.
fn violation(height: u32, asset: &AssetId, hosted: Amount, expected: Option<Amount>) -> StateError {
    StateError::Conservation(ConservationError {
        asset: *asset,
        height,
        hosted,
        expected,
    })
}

/// The recount of item 1: the balances of every asset plus its escrow total against `hosted`, and
/// a balance in an asset that is not registered. Read only once the asset layer exists.
fn check_held(ledger: &Ledger, height: u32) -> Result<(), StateError> {
    if ledger.assets().is_none() {
        return Ok(());
    }
    let sums = balance_sums(ledger.accounts()).map_err(|asset| {
        let hosted = ledger
            .supply()
            .get(&asset)
            .map_or(Amount::ZERO, |c| c.hosted);
        violation(height, &asset, hosted, None)
    })?;
    for (asset, counters) in ledger.supply().iter() {
        let held = sums.get(asset).copied().unwrap_or(Amount::ZERO);
        let escrow = ledger.escrow_total(asset)?;
        let expected = held.checked_add(escrow).ok();
        if expected != Some(counters.hosted) {
            return Err(violation(height, asset, counters.hosted, expected));
        }
    }
    if let Some(asset) = sums
        .keys()
        .find(|asset| ledger.supply().get(asset).is_none())
    {
        return Err(violation(height, asset, Amount::ZERO, None));
    }
    Ok(())
}

/// A sum that may pass 128 bits: its low 128 bits and the number of carries out of them.
#[derive(Debug, Clone, Copy, Default)]
struct Wide {
    low: u128,
    carries: u64,
}

impl Wide {
    fn of(value: Amount) -> Wide {
        Wide {
            low: value.units(),
            carries: 0,
        }
    }

    fn is_zero(self) -> bool {
        self.low == 0 && self.carries == 0
    }

    fn add(&mut self, value: Amount) -> Result<(), StateError> {
        self.join(Wide::of(value))
    }

    fn join(&mut self, other: Wide) -> Result<(), StateError> {
        let (low, carried) = self.low.overflowing_add(other.low);
        self.low = low;
        self.carries = self
            .carries
            .checked_add(other.carries)
            .and_then(|carries| carries.checked_add(u64::from(carried)))
            .ok_or(StateError::Invariant("a sum of balances overflows"))?;
        Ok(())
    }

    /// `self - other`, when it is not negative and fits 128 bits.
    fn minus(self, other: Wide) -> Option<Amount> {
        let borrow = u64::from(self.low < other.low);
        let carries = self
            .carries
            .checked_sub(other.carries)?
            .checked_sub(borrow)?;
        (carries == 0).then(|| Amount::new(self.low.wrapping_sub(other.low)))
    }
}

/// The check that follows every block: [`check_supply`] made on what the block touched.
///
/// `check_conservation` runs in full (it reads the counters, one row per asset). Item 1 of the
/// supply invariant (the balances and the escrow total of X equal `hosted(X)`) is checked for the
/// assets the block touched, from the before-images that the block's open scope holds: for each
/// such asset X
///
/// ```text
/// expected = hosted_before + sum(balances after) + escrow_after - sum(balances before) - escrow_before
/// ```
///
/// over the accounts the scope touched (an account the block did not touch has the balances it had),
/// and `expected` must be `hosted(X)` now. When the sums were right before the block (the full
/// recount of [`check_supply`] made them right at the start, at an import and at a replay, and this
/// check keeps them right) `expected` is the sum that the full recount reads, so the verdict, and the
/// values named in the error, are the full check's. A state with no open scope, and one whose
/// scope holds a whole-supply image, is checked in full.
pub(crate) fn check_supply_touched(ledger: &Ledger, height: u32) -> Result<(), StateError> {
    check_conservation(ledger.supply(), height)?;
    if ledger.assets().is_none() {
        return Ok(());
    }
    let Some(log) = ledger.open_scope() else {
        return check_held(ledger, height);
    };
    let supply_before = match log.supply_images() {
        crate::undo::SupplyImage::None => None,
        crate::undo::SupplyImage::Counters(images) => Some(images),
        crate::undo::SupplyImage::Full(_) => return check_held(ledger, height),
    };
    let escrow_before = &log.escrow_images().totals;
    let mut assets: std::collections::BTreeSet<AssetId> = std::collections::BTreeSet::new();
    assets.extend(supply_before.into_iter().flat_map(|images| images.keys()));
    assets.extend(escrow_before.keys());
    let mut before: BTreeMap<AssetId, Wide> = BTreeMap::new();
    let mut after: BTreeMap<AssetId, Wide> = BTreeMap::new();
    for (address, image) in log.account_images() {
        for (images, account) in [
            (&mut before, image.as_ref()),
            (&mut after, ledger.account(address)),
        ] {
            for (asset, balance) in account.into_iter().flat_map(|account| account.balances()) {
                assets.insert(*asset);
                images.entry(*asset).or_default().add(*balance)?;
            }
        }
    }
    for asset in &assets {
        let escrow_after = ledger.escrow_total(asset)?;
        let counters = ledger.supply().get(asset);
        let sum_after = after.get(asset).copied().unwrap_or_default();
        let Some(counters) = counters else {
            // Not registered: nothing may be held of it.
            if !sum_after.is_zero() || escrow_after != Amount::ZERO {
                return Err(violation(height, asset, Amount::ZERO, None));
            }
            continue;
        };
        let hosted_before = match supply_before.and_then(|images| images.get(asset)) {
            Some(image) => image.map_or(Amount::ZERO, |counters| counters.hosted),
            None => counters.hosted,
        };
        let escrow_was = match escrow_before.get(asset) {
            Some(total) => Amount::new(total.unwrap_or(0)),
            None => escrow_after,
        };
        let mut gained = Wide::of(hosted_before);
        gained.add(escrow_after)?;
        gained.join(sum_after)?;
        let mut lost = Wide::of(escrow_was);
        lost.join(before.get(asset).copied().unwrap_or_default())?;
        let expected = gained.minus(lost);
        if expected != Some(counters.hosted) {
            return Err(violation(height, asset, counters.hosted, expected));
        }
    }
    Ok(())
}
