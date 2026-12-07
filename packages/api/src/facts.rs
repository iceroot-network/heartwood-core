//! What the operations of a transaction need beyond its bytes, read once per answer
//! (`docs/spec/api.md` section 5): the currency of every registered asset a transaction names and
//! the record of every lock a claim or a refund names.
//!
//! The renderer is synchronous and the reads are not, so a controller gathers the facts of the
//! transactions it is about to show ([`Facts::gather`]) and hands them to the renderer. On a
//! network where the asset layer is not in force nothing is read and the facts stay empty, so
//! every answer of such a network is the answer of the release before the layer.

use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::assets::native_asset_id;
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::{Address, AssetId};
use serde_json::{Value, json};

use crate::context::ApiContext;
use crate::errors::ApiError;
use crate::response;
use crate::text;
use crate::views::LockRecord;

/// The `Currency` of a native asset from its symbol and decimals.
pub fn currency_of(asset: &AssetId, symbol: &str, decimals: u8) -> Value {
    json!({
        "symbol": symbol,
        "decimals": decimals,
        "metadata": { "asset_id": asset.to_hex() },
    })
}

/// The facts of a set of transactions.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    /// Whether the asset layer is in force for the transactions (`asset_totals` is written).
    layer: bool,
    /// The currency of each non-ROOT asset the transactions name.
    currencies: BTreeMap<AssetId, Value>,
    /// The asset each creating transaction makes, by transaction id.
    created: BTreeMap<[u8; 32], AssetId>,
    /// The lock each claiming or refunding transaction names, by escrow id.
    locks: BTreeMap<[u8; 32], LockRecord>,
}

impl Facts {
    /// The facts of a network where the layer is not in force: nothing beyond ROOT.
    pub fn none() -> Facts {
        Facts::default()
    }

    /// Whether the asset layer is in force for the transactions these facts belong to.
    pub fn layer(&self) -> bool {
        self.layer
    }

    /// The `Currency` of `asset`: ROOT's, or a registered asset's.
    pub fn currency(&self, asset: &AssetId) -> Option<Value> {
        response::currency(asset).or_else(|| self.currencies.get(asset).cloned())
    }

    /// The asset the transaction `id` creates.
    pub fn created(&self, id: &[u8; 32]) -> Option<AssetId> {
        self.created.get(id).copied()
    }

    /// The lock `id`.
    pub fn lock(&self, id: &[u8; 32]) -> Option<&LockRecord> {
        self.locks.get(id)
    }

    /// Read the facts of `transactions`. `layer` says whether the asset layer is in force for them;
    /// when it is not, nothing is read.
    pub async fn gather(
        context: &ApiContext,
        transactions: &[Transaction<Operation>],
        layer: bool,
    ) -> Result<Facts, ApiError> {
        let mut facts = Facts {
            layer,
            ..Facts::default()
        };
        if !layer {
            return Ok(facts);
        }
        let mut assets: BTreeSet<AssetId> = BTreeSet::new();
        let mut lock_ids: BTreeSet<[u8; 32]> = BTreeSet::new();
        for transaction in transactions {
            let unsigned = transaction.unsigned();
            match &unsigned.operation {
                Operation::GenesisIssue(body) => {
                    assets.insert(AssetId::from_bytes(body.asset_id));
                }
                Operation::Transfer(body) => {
                    assets.insert(AssetId::from_bytes(body.asset_id));
                }
                Operation::Burn(body) => {
                    assets.insert(AssetId::from_bytes(body.asset_id));
                }
                Operation::AssetCreate(body) => {
                    if let Some(genesis) = context.network.genesis_hash {
                        let creator = Address::from_bytes(unsigned.sender);
                        let id = native_asset_id(
                            context.network.chain_id,
                            &genesis,
                            &creator,
                            unsigned.nonce,
                        );
                        facts.created.insert(transaction.id().0, id);
                        facts.currencies.insert(
                            id,
                            currency_of(&id, body.symbol.as_str(), body.decimals.get()),
                        );
                    }
                }
                Operation::AssetExit(body) => {
                    assets.insert(body.asset);
                }
                Operation::TimeLockTransfer(body) => {
                    assets.insert(body.asset);
                }
                Operation::HtlcLock(body) => {
                    assets.insert(body.asset);
                }
                Operation::TimeLockClaim(body) => {
                    lock_ids.extend(body.ids().iter().map(|id| *id.as_bytes()));
                }
                Operation::HtlcClaim(body) => {
                    lock_ids.insert(*body.escrow.as_bytes());
                }
                Operation::HtlcRefund(body) => {
                    lock_ids.insert(*body.escrow.as_bytes());
                }
                Operation::Swap(body) => {
                    assets.insert(*body.offer().give_asset());
                    assets.insert(*body.offer().want_asset());
                }
                _ => {}
            }
        }
        for id in lock_ids {
            if let Some(lock) = context.state.lock(id).await? {
                assets.insert(lock.asset);
                facts.locks.insert(id, lock);
            }
        }
        facts.resolve(context, assets).await?;
        Ok(facts)
    }

    /// The facts of the currencies of `assets`, for a route that shows amounts of them (balances,
    /// locks) and no transaction. Nothing is read where the layer is not in force.
    pub async fn for_assets(
        context: &ApiContext,
        assets: Vec<AssetId>,
        layer: bool,
    ) -> Result<Facts, ApiError> {
        let mut facts = Facts {
            layer,
            ..Facts::default()
        };
        if layer {
            facts.resolve(context, assets.into_iter().collect()).await?;
        }
        Ok(facts)
    }

    /// Read the currency of every asset of `assets` that is not ROOT and not known yet.
    async fn resolve(
        &mut self,
        context: &ApiContext,
        assets: BTreeSet<AssetId>,
    ) -> Result<(), ApiError> {
        for asset in assets {
            if asset.is_root() || self.currencies.contains_key(&asset) {
                continue;
            }
            if let Some(record) = context.state.asset_record(asset).await? {
                self.currencies.insert(
                    asset,
                    currency_of(&asset, record.symbol.as_str(), record.decimals.get()),
                );
            }
        }
        Ok(())
    }
}

/// The totals of one asset in a transaction or a block (`docs/spec/api.md` section 4.6).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Totals {
    /// Units made by a creation.
    pub issued: u128,
    /// Units destroyed by a burn.
    pub burned: u128,
    /// Units that left the chain by an exit.
    pub exited: u128,
    /// Units that left a balance for escrow or for the other side of a swap.
    pub outflow: u128,
    /// Units credited by a creation, a claim, a refund or a swap.
    pub inflow: u128,
}

/// The totals of `transactions`, by asset. A sum that does not fit 128 bits is a fault of the node.
pub fn totals_of<'a>(
    transactions: impl IntoIterator<Item = &'a Transaction<Operation>>,
    facts: &Facts,
) -> Result<BTreeMap<AssetId, Totals>, ApiError> {
    let mut all: BTreeMap<AssetId, Totals> = BTreeMap::new();
    let add = |all: &mut BTreeMap<AssetId, Totals>,
               asset: AssetId,
               pick: fn(&mut Totals) -> &mut u128,
               units: u128|
     -> Result<(), ApiError> {
        let slot = pick(all.entry(asset).or_default());
        *slot = slot.checked_add(units).ok_or_else(|| {
            heartwood_kernel::error!("API: a per-asset total overflows");
            ApiError::internal()
        })?;
        Ok(())
    };
    for transaction in transactions {
        match &transaction.unsigned().operation {
            Operation::AssetCreate(body) => {
                let asset = facts
                    .created(&transaction.id().0)
                    .ok_or_else(ApiError::internal)?;
                add(&mut all, asset, |t| &mut t.issued, body.supply())?;
                add(&mut all, asset, |t| &mut t.inflow, body.supply())?;
            }
            Operation::Burn(body) => {
                let asset = AssetId::from_bytes(body.asset_id);
                add(&mut all, asset, |t| &mut t.burned, body.amount)?;
            }
            Operation::AssetExit(body) => {
                add(&mut all, body.asset, |t| &mut t.exited, body.amount())?;
            }
            Operation::TimeLockTransfer(body) => {
                for entry in body.entries() {
                    add(&mut all, body.asset, |t| &mut t.outflow, entry.amount())?;
                }
            }
            Operation::HtlcLock(body) => {
                add(&mut all, body.asset, |t| &mut t.outflow, body.amount())?;
            }
            Operation::TimeLockClaim(body) => {
                for id in body.ids() {
                    let lock = facts.lock(id.as_bytes()).ok_or_else(ApiError::internal)?;
                    add(&mut all, lock.asset, |t| &mut t.inflow, lock.amount)?;
                }
            }
            Operation::HtlcClaim(body) => {
                let lock = facts
                    .lock(body.escrow.as_bytes())
                    .ok_or_else(ApiError::internal)?;
                add(&mut all, lock.asset, |t| &mut t.inflow, lock.amount)?;
            }
            Operation::HtlcRefund(body) => {
                let lock = facts
                    .lock(body.escrow.as_bytes())
                    .ok_or_else(ApiError::internal)?;
                add(&mut all, lock.asset, |t| &mut t.inflow, lock.amount)?;
            }
            Operation::Swap(body) => {
                let offer = body.offer();
                for (asset, units) in [
                    (*offer.give_asset(), offer.give_amount()),
                    (*offer.want_asset(), offer.want_amount()),
                ] {
                    add(&mut all, asset, |t| &mut t.outflow, units)?;
                    add(&mut all, asset, |t| &mut t.inflow, units)?;
                }
            }
            _ => {}
        }
    }
    Ok(all)
}

/// The `asset_totals` member: a list ordered by asset id with one element for each asset that
/// `totals` holds.
pub fn totals_value(totals: &BTreeMap<AssetId, Totals>, facts: &Facts) -> Result<Value, ApiError> {
    let mut list = Vec::with_capacity(totals.len());
    for (asset, total) in totals {
        let currency = facts.currency(asset).ok_or_else(|| {
            heartwood_kernel::error!("API: a total names an asset with no currency");
            ApiError::internal()
        })?;
        list.push(json!({
            "currency": currency,
            "issued": text::amount_text(total.issued),
            "burned": text::amount_text(total.burned),
            "exited": text::amount_text(total.exited),
            "outflow": text::amount_text(total.outflow),
            "inflow": text::amount_text(total.inflow),
        }));
    }
    Ok(Value::Array(list))
}
