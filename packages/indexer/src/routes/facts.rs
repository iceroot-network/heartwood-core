//! What the operations of a transaction need beyond its bytes (`docs/spec/api.md` section 5), read
//! from the index's tables once per answer: the currency of every native asset a transaction
//! names, the asset each creating transaction made and the record of every lock a claim or a
//! refund names. The per-asset totals of a transaction or a block (`api.md` section 4.6) are read
//! from the operations the index stored.
//!
//! On a network where the asset layer is not in force nothing is read and the facts stay empty, so
//! every answer of such a network is the answer of the release before the layer.

use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::AssetId;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Value, json};

use super::errors::ApiError;
use super::render;
use super::search::{corrupt, id32, u128_of};
use super::text;
use crate::assets::LockFact;

/// The `Currency` of a native asset from its symbol and decimals.
pub fn currency_of(asset: &[u8; 32], symbol: &str, decimals: u8) -> Value {
    json!({
        "symbol": symbol,
        "decimals": decimals,
        "metadata": { "asset_id": text::hex_text(asset) },
    })
}

/// The facts of a set of transactions.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    /// Whether the asset layer is in force for the transactions (`asset_totals` is written).
    layer: bool,
    /// The currency of each non-ROOT asset the transactions name.
    currencies: BTreeMap<[u8; 32], Value>,
    /// The asset each creating transaction made, by transaction id.
    created: BTreeMap<[u8; 32], [u8; 32]>,
    /// The lock each claiming or refunding transaction names, by escrow id.
    locks: BTreeMap<[u8; 32], LockFact>,
}

/// The totals of one asset in a transaction or a block (`api.md` section 4.6).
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

impl Facts {
    /// The facts of a network where the layer is not in force: nothing beyond ROOT.
    pub fn none() -> Facts {
        Facts::default()
    }

    /// Whether the asset layer is in force for the transactions these facts belong to.
    pub fn layer(&self) -> bool {
        self.layer
    }

    /// The `Currency` of `asset`: ROOT's, or a native asset's.
    pub fn currency(&self, asset: &[u8; 32]) -> Option<Value> {
        render::currency(&AssetId::from_bytes(*asset))
            .or_else(|| self.currencies.get(asset).cloned())
    }

    /// The asset the transaction `id` created.
    pub fn created(&self, id: &[u8; 32]) -> Option<[u8; 32]> {
        self.created.get(id).copied()
    }

    /// The lock `id`.
    pub fn lock(&self, id: &[u8; 32]) -> Option<&LockFact> {
        self.locks.get(id)
    }

    /// Read the facts of `transactions`, which are in the block at `height`. Nothing is read where
    /// the asset layer is not in force for that block.
    pub fn gather(
        context: &super::Context,
        connection: &Connection,
        height: u32,
        transactions: &[&Transaction<Operation>],
    ) -> Result<Facts, ApiError> {
        let params = render::params_of_indexed(context, connection, height)?;
        if !params.seedbed_features().any() {
            return Ok(Facts::none());
        }
        let mut facts = Facts {
            layer: true,
            ..Facts::default()
        };
        let mut assets: BTreeSet<[u8; 32]> = BTreeSet::new();
        let mut lock_ids: BTreeSet<[u8; 32]> = BTreeSet::new();
        for transaction in transactions {
            match &transaction.unsigned().operation {
                Operation::GenesisIssue(body) => {
                    assets.insert(body.asset_id);
                }
                Operation::Transfer(body) => {
                    assets.insert(body.asset_id);
                }
                Operation::Burn(body) => {
                    assets.insert(body.asset_id);
                }
                Operation::AssetCreate(_) => {
                    let id = transaction.id().0;
                    if let Some(asset) = created_by(connection, &id)? {
                        facts.created.insert(id, asset);
                        assets.insert(asset);
                    }
                }
                Operation::AssetExit(body) => {
                    assets.insert(*body.asset.as_bytes());
                }
                Operation::TimeLockTransfer(body) => {
                    assets.insert(*body.asset.as_bytes());
                }
                Operation::HtlcLock(body) => {
                    assets.insert(*body.asset.as_bytes());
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
                    assets.insert(*body.offer().give_asset().as_bytes());
                    assets.insert(*body.offer().want_asset().as_bytes());
                }
                _ => {}
            }
        }
        for id in lock_ids {
            if let Some(lock) = lock_at(connection, &id)? {
                assets.insert(lock.asset);
                facts.locks.insert(id, lock);
            }
        }
        facts.resolve(connection, assets)?;
        Ok(facts)
    }

    /// The facts of the currencies of `assets`, for a route that shows amounts of them and no
    /// transaction. Nothing is read where `layer` is false.
    pub fn for_assets(
        connection: &Connection,
        layer: bool,
        assets: impl IntoIterator<Item = [u8; 32]>,
    ) -> Result<Facts, ApiError> {
        let mut facts = Facts {
            layer,
            ..Facts::default()
        };
        if layer {
            facts.resolve(connection, assets.into_iter().collect())?;
        }
        Ok(facts)
    }

    /// Read the currency of every asset of `assets` that is not ROOT and not known yet.
    fn resolve(
        &mut self,
        connection: &Connection,
        assets: BTreeSet<[u8; 32]>,
    ) -> Result<(), ApiError> {
        for asset in assets {
            if AssetId::from_bytes(asset).is_root() || self.currencies.contains_key(&asset) {
                continue;
            }
            if let Some((symbol, decimals)) = native_currency(connection, &asset)? {
                self.currencies
                    .insert(asset, currency_of(&asset, &symbol, decimals));
            }
        }
        Ok(())
    }
}

/// The symbol and the decimals the index holds for the native asset `asset`.
pub fn native_currency(
    connection: &Connection,
    asset: &[u8; 32],
) -> Result<Option<(String, u8)>, ApiError> {
    let row: Option<(String, i64)> = connection
        .query_row(
            "SELECT symbol, decimals FROM native_assets WHERE asset = ?1",
            [asset.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    row.map(|(symbol, decimals)| {
        let decimals = u8::try_from(decimals).map_err(|_| corrupt("decimals"))?;
        Ok((symbol, decimals))
    })
    .transpose()
}

/// The native asset the transaction `id` created.
fn created_by(connection: &Connection, id: &[u8; 32]) -> Result<Option<[u8; 32]>, ApiError> {
    let asset: Option<Vec<u8>> = connection
        .query_row(
            "SELECT asset FROM native_assets WHERE tx_id = ?1",
            [id.as_slice()],
            |row| row.get(0),
        )
        .optional()?;
    asset.map(id32).transpose()
}

/// What a claim or a refund reads of the lock `id`.
fn lock_at(connection: &Connection, id: &[u8; 32]) -> Result<Option<LockFact>, ApiError> {
    let row: Option<crate::assets::LockColumns> = connection
        .query_row(
            "SELECT asset, amount, sender, recipient FROM locks WHERE id = ?1",
            [id.as_slice()],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    row.map(|(asset, amount, sender, recipient)| {
        Ok(LockFact {
            asset: id32(asset)?,
            amount: u128_of(amount)?,
            sender: id32(sender)?,
            recipient: id32(recipient)?,
        })
    })
    .transpose()
}

/// The totals of the operations the index stored for the block at `height`, of one transaction
/// when `position` is given: a creation counts its credits as issued and as inflow, a burn as
/// burned, an exit as exited, a lock as outflow, a claim or a refund as inflow, a swap as outflow
/// and inflow of both assets (`api.md` section 4.6).
pub fn totals_at(
    connection: &Connection,
    height: u32,
    position: Option<u32>,
) -> Result<BTreeMap<[u8; 32], Totals>, ApiError> {
    let mut statement = connection.prepare(
        "SELECT type, asset, amount, sign FROM operations
         WHERE height = ?1 AND (?2 IS NULL OR position = ?2) AND asset IS NOT NULL
               AND type IN ('BURN', 'ASSET_CREATE', 'ASSET_EXIT', 'TIME_LOCK_TRANSFER',
                            'HTLC_LOCK', 'TIME_LOCK_CLAIM', 'HTLC_CLAIM', 'HTLC_REFUND', 'SWAP')",
    )?;
    let rows = statement
        .query_map(params![i64::from(height), position.map(i64::from)], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Vec<u8>>(1)?,
                row.get::<_, Vec<u8>>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut all: BTreeMap<[u8; 32], Totals> = BTreeMap::new();
    for (kind, asset, amount, sign) in rows {
        let (asset, units) = (id32(asset)?, u128_of(amount)?);
        let credit = sign > 0;
        let entry = all.entry(asset).or_default();
        match (kind.as_str(), credit) {
            ("BURN", false) => bump(&mut entry.burned, units)?,
            ("ASSET_CREATE", true) => {
                bump(&mut entry.issued, units)?;
                bump(&mut entry.inflow, units)?;
            }
            ("ASSET_EXIT", false) => bump(&mut entry.exited, units)?,
            ("TIME_LOCK_TRANSFER" | "HTLC_LOCK" | "SWAP", false) => {
                bump(&mut entry.outflow, units)?
            }
            ("TIME_LOCK_CLAIM" | "HTLC_CLAIM" | "HTLC_REFUND" | "SWAP", true) => {
                bump(&mut entry.inflow, units)?;
            }
            _ => {}
        }
    }
    Ok(all)
}

fn bump(slot: &mut u128, units: u128) -> Result<(), ApiError> {
    *slot = slot
        .checked_add(units)
        .ok_or_else(|| corrupt("a per-asset total that overflows"))?;
    Ok(())
}

/// The `asset_totals` member: a list ordered by asset id with one element for each asset that
/// `totals` holds.
pub fn totals_value(totals: &BTreeMap<[u8; 32], Totals>, facts: &Facts) -> Result<Value, ApiError> {
    let mut list = Vec::with_capacity(totals.len());
    for (asset, total) in totals {
        let currency = facts.currency(asset).ok_or_else(|| {
            heartwood_kernel::error!("Indexer: a total names an asset with no currency");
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
