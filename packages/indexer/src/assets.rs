//! What the operations of the asset group do to the history (`indexer.md` sections 2.19 to 2.22
//! and 3, `api.md` section 5): their balance operations, their rows of the received table, the
//! native assets a block creates, the locks it opens and closes and the swaps it executes.
//!
//! Like [`crate::effects`], the functions here read decoded values and return records, so two
//! indexers at one block derive the same rows. A claim or a refund names a lock and nothing else:
//! its credit is read from the record of the lock, which the index holds from the block that
//! opened it ([`Env`]).

use std::collections::{BTreeMap, BTreeSet};

use heartwood_crypto::assets::{EscrowId, native_asset_id};
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::Operation;
use heartwood_primitives::{Address, AssetId};

use crate::effects::{Change, Credit, Op, Sign};

/// The ROOT asset id.
const ROOT: [u8; 32] = [0; 32];

/// The asset, amount, sender and recipient columns of a lock as the index stores them.
pub type LockColumns = (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>);

/// What a claim or a refund needs of the lock it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockFact {
    /// The asset held.
    pub asset: [u8; 32],
    /// The units held.
    pub amount: u128,
    /// The account that opened the lock.
    pub sender: [u8; 32],
    /// The account a claim credits.
    pub recipient: [u8; 32],
}

/// What releases a lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockTerms {
    /// A time lock: claimable from this slot.
    TimeLock {
        /// The first slot at which it may be claimed.
        unlock_slot: u32,
    },
    /// A hash lock.
    Htlc {
        /// The hash a claim's secret must give.
        hash_lock: [u8; 32],
        /// The height from which the sender may refund it.
        expiry_height: u32,
    },
}

/// A lock a block opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockRow {
    /// The escrow id.
    pub id: [u8; 32],
    /// The position of the opening transaction in the block.
    pub position: u32,
    /// The opening transaction.
    pub tx_id: [u8; 32],
    /// What releases it.
    pub terms: LockTerms,
    /// What the claim and refund read.
    pub fact: LockFact,
}

/// A lock a block closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClosureRow {
    /// The escrow id.
    pub id: [u8; 32],
    /// The position of the closing transaction in the block.
    pub position: u32,
    /// The closing transaction.
    pub tx_id: [u8; 32],
    /// Whether the sender got the units back (a refund) and not the recipient (a claim).
    pub refunded: bool,
    /// The secret a claim of a hash lock revealed.
    pub secret: Option<[u8; 32]>,
}

/// A native asset a block created.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeAsset {
    /// The asset's id.
    pub asset: [u8; 32],
    /// The position of the creating transaction in the block.
    pub position: u32,
    /// The creating transaction.
    pub tx_id: [u8; 32],
    /// The creator.
    pub creator: [u8; 32],
    /// The symbol.
    pub symbol: String,
    /// The decimals.
    pub decimals: u8,
}

/// A swap a block executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapRow {
    /// The offer's id.
    pub offer_id: [u8; 32],
    /// The position of the swap transaction in the block.
    pub position: u32,
    /// The swap transaction.
    pub tx_id: [u8; 32],
    /// The offer's maker.
    pub maker: [u8; 32],
    /// The taker: the transaction's sender.
    pub taker: [u8; 32],
    /// The asset the maker gave.
    pub give_asset: [u8; 32],
    /// The units the maker gave.
    pub give_amount: u128,
    /// The asset the taker gave.
    pub want_asset: [u8; 32],
    /// The units the taker gave.
    pub want_amount: u128,
}

/// What a block's asset-group transactions derived beyond operations and received rows. Empty for
/// a block that has none, and on a network where the asset layer is not in force.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssetRows {
    /// The native assets created.
    pub assets: Vec<NativeAsset>,
    /// The locks opened.
    pub locks: Vec<LockRow>,
    /// The locks closed.
    pub closures: Vec<ClosureRow>,
    /// The swaps executed.
    pub swaps: Vec<SwapRow>,
    /// The transactions that name an asset, as (position, asset): the asset's history.
    pub named: Vec<(u32, [u8; 32])>,
}

impl AssetRows {
    /// Whether the block derived nothing.
    pub fn is_empty(&self) -> bool {
        self.assets.is_empty()
            && self.locks.is_empty()
            && self.closures.is_empty()
            && self.swaps.is_empty()
            && self.named.is_empty()
    }
}

/// What the derivation could not do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssetError {
    /// A creation, and the indexer does not know the chain's id and genesis hash.
    NoChain,
    /// A claim or a refund names a lock the index does not hold.
    UnknownLock([u8; 32]),
}

impl std::fmt::Display for AssetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AssetError::NoChain => {
                write!(f, "an asset creation and no chain id and genesis hash")
            }
            AssetError::UnknownLock(id) => {
                write!(f, "a claim or refund of a lock the index does not hold")?;
                write!(f, " ({})", hex_of(id))
            }
        }
    }
}

fn hex_of(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

/// The facts a block's derivation reads: the chain and the locks.
pub struct Env<'a> {
    chain: Option<(u64, [u8; 32])>,
    held: &'a dyn Fn(&[u8; 32]) -> Option<LockFact>,
    opened: BTreeMap<[u8; 32], LockFact>,
}

impl<'a> Env<'a> {
    /// The facts of a block of the chain `chain` (its id and genesis hash, none when unknown),
    /// with `held` giving a lock the index holds from an earlier block.
    pub fn new(
        chain: Option<(u64, [u8; 32])>,
        held: &'a dyn Fn(&[u8; 32]) -> Option<LockFact>,
    ) -> Env<'a> {
        Env {
            chain,
            held,
            opened: BTreeMap::new(),
        }
    }

    fn lock(&self, id: &EscrowId) -> Result<LockFact, AssetError> {
        let id = id.as_bytes();
        (self.opened.get(id).copied())
            .or_else(|| (self.held)(id))
            .ok_or(AssetError::UnknownLock(*id))
    }
}

/// What the derivation gives for one transaction of the asset group.
#[derive(Debug, Default)]
pub struct Derived {
    /// The operations: the fee, then the body's.
    pub operations: Vec<Op>,
    /// The rows of the received table, in body order.
    pub credits: Vec<Credit>,
}

fn credit_op(kind: &'static str, address: [u8; 32], asset: [u8; 32], amount: u128) -> Op {
    Op {
        kind,
        address,
        change: Some(Change {
            asset,
            amount,
            sign: Sign::Credit,
        }),
        related: None,
    }
}

fn debit_op(kind: &'static str, address: [u8; 32], asset: [u8; 32], amount: u128) -> Op {
    Op {
        kind,
        address,
        change: Some(Change {
            asset,
            amount,
            sign: Sign::Debit,
        }),
        related: None,
    }
}

fn row(
    position: u32,
    kind: &'static str,
    address: [u8; 32],
    sender: [u8; 32],
    asset: [u8; 32],
    amount: u128,
) -> Credit {
    Credit {
        index: position,
        kind,
        address,
        sender: Some(sender),
        asset,
        amount,
    }
}

/// Whether the operation belongs to the asset group (types 3/0 to 3/12).
pub fn is_asset_group(operation: &Operation) -> bool {
    operation.type_pair().0 == 3
}

/// The operations, received rows and records of the transaction at `position`, when it is of the
/// asset group (`None` for any other transaction: [`crate::effects`] derives those). `rows`
/// collects the records; `env` supplies the chain and the locks.
pub fn derive(
    position: u32,
    transaction: &Transaction<Operation>,
    env: &mut Env<'_>,
    rows: &mut AssetRows,
) -> Result<Option<Derived>, AssetError> {
    let unsigned = transaction.unsigned();
    if !is_asset_group(&unsigned.operation) {
        return Ok(None);
    }
    let sender = unsigned.sender;
    let tx_id = transaction.id();
    let name = unsigned.operation.type_name();
    let mut derived = Derived::default();
    if unsigned.fee > 0 {
        derived
            .operations
            .push(debit_op("FEE", sender, ROOT, unsigned.fee));
    }
    // The assets the body names or moves, for the asset's history.
    let mut named: BTreeSet<[u8; 32]> = BTreeSet::new();
    let ops = &mut derived.operations;
    let credits = &mut derived.credits;
    match &unsigned.operation {
        Operation::AssetCreate(create) => {
            let (chain_id, genesis) = env.chain.ok_or(AssetError::NoChain)?;
            let asset = *native_asset_id(
                chain_id,
                &genesis,
                &Address::from_bytes(sender),
                unsigned.nonce,
            )
            .as_bytes();
            rows.assets.push(NativeAsset {
                asset,
                position,
                tx_id: tx_id.0,
                creator: sender,
                symbol: create.symbol.as_str().to_owned(),
                decimals: create.decimals.get(),
            });
            named.insert(asset);
            for entry in create.distribution() {
                let recipient = *entry.recipient.as_bytes();
                ops.push(credit_op(name, recipient, asset, entry.amount));
                credits.push(row(
                    position,
                    "asset_create",
                    recipient,
                    sender,
                    asset,
                    entry.amount,
                ));
            }
            if create.remainder() > 0 {
                ops.push(credit_op(name, sender, asset, create.remainder()));
                credits.push(row(
                    position,
                    "asset_create",
                    sender,
                    sender,
                    asset,
                    create.remainder(),
                ));
            }
        }
        Operation::AssetExit(exit) => {
            let asset = *exit.asset.as_bytes();
            named.insert(asset);
            ops.push(debit_op(name, sender, asset, exit.amount()));
        }
        Operation::AssetMetadataUpdate(update) => {
            named.insert(*update.asset.as_bytes());
            ops.push(plain(name, sender));
        }
        Operation::AuthorityPropose(body) => {
            named.insert(*body.asset.as_bytes());
            ops.push(plain(name, sender));
        }
        Operation::AuthorityAccept(body)
        | Operation::AuthorityCancel(body)
        | Operation::AuthorityRenounce(body) => {
            named.insert(*body.asset.as_bytes());
            ops.push(plain(name, sender));
        }
        Operation::TimeLockTransfer(lock) => {
            let asset = *lock.asset.as_bytes();
            named.insert(asset);
            for (index, entry) in lock.entries().iter().enumerate() {
                let id = EscrowId::time_lock(&tx_id, u16::try_from(index).unwrap_or(u16::MAX));
                let fact = LockFact {
                    asset,
                    amount: entry.amount(),
                    sender,
                    recipient: *entry.recipient().as_bytes(),
                };
                env.opened.insert(*id.as_bytes(), fact);
                rows.locks.push(LockRow {
                    id: *id.as_bytes(),
                    position,
                    tx_id: tx_id.0,
                    terms: LockTerms::TimeLock {
                        unlock_slot: entry.unlock_slot(),
                    },
                    fact,
                });
                ops.push(debit_op(name, sender, asset, entry.amount()));
            }
        }
        Operation::HtlcLock(lock) => {
            let asset = *lock.asset.as_bytes();
            named.insert(asset);
            let id = EscrowId::htlc(&tx_id);
            let fact = LockFact {
                asset,
                amount: lock.amount(),
                sender,
                recipient: *lock.recipient.as_bytes(),
            };
            env.opened.insert(*id.as_bytes(), fact);
            rows.locks.push(LockRow {
                id: *id.as_bytes(),
                position,
                tx_id: tx_id.0,
                terms: LockTerms::Htlc {
                    hash_lock: lock.hash_lock,
                    expiry_height: lock.expiry_height,
                },
                fact,
            });
            ops.push(debit_op(name, sender, asset, lock.amount()));
        }
        Operation::TimeLockClaim(claim) => {
            for id in claim.ids() {
                let lock = env.lock(id)?;
                named.insert(lock.asset);
                ops.push(credit_op(name, lock.recipient, lock.asset, lock.amount));
                credits.push(row(
                    position,
                    "time_lock_claim",
                    lock.recipient,
                    lock.sender,
                    lock.asset,
                    lock.amount,
                ));
                rows.closures.push(ClosureRow {
                    id: *id.as_bytes(),
                    position,
                    tx_id: tx_id.0,
                    refunded: false,
                    secret: None,
                });
            }
        }
        Operation::HtlcClaim(claim) => {
            let lock = env.lock(&claim.escrow)?;
            named.insert(lock.asset);
            ops.push(credit_op(name, lock.recipient, lock.asset, lock.amount));
            credits.push(row(
                position,
                "htlc_claim",
                lock.recipient,
                lock.sender,
                lock.asset,
                lock.amount,
            ));
            rows.closures.push(ClosureRow {
                id: *claim.escrow.as_bytes(),
                position,
                tx_id: tx_id.0,
                refunded: false,
                secret: Some(claim.secret),
            });
        }
        Operation::HtlcRefund(refund) => {
            let lock = env.lock(&refund.escrow)?;
            named.insert(lock.asset);
            ops.push(credit_op(name, lock.sender, lock.asset, lock.amount));
            credits.push(row(
                position,
                "htlc_refund",
                lock.sender,
                lock.sender,
                lock.asset,
                lock.amount,
            ));
            rows.closures.push(ClosureRow {
                id: *refund.escrow.as_bytes(),
                position,
                tx_id: tx_id.0,
                refunded: true,
                secret: None,
            });
        }
        Operation::Swap(swap) => {
            let offer = swap.offer();
            let maker = *offer.maker().as_bytes();
            let (give_asset, give_amount) = (*offer.give_asset().as_bytes(), offer.give_amount());
            let (want_asset, want_amount) = (*offer.want_asset().as_bytes(), offer.want_amount());
            named.insert(give_asset);
            named.insert(want_asset);
            // The taker pays the want side to the maker, then the maker pays the give side to the
            // taker (the order of `api.md` section 5).
            for (payer, payee, asset, units) in [
                (sender, maker, want_asset, want_amount),
                (maker, sender, give_asset, give_amount),
            ] {
                let debit = u32::try_from(ops.len()).unwrap_or(u32::MAX);
                ops.push(debit_op(name, payer, asset, units));
                let mut credited = credit_op(name, payee, asset, units);
                credited.related = Some(debit);
                ops.push(credited);
            }
            credits.push(row(
                position,
                "swap",
                sender,
                maker,
                give_asset,
                give_amount,
            ));
            credits.push(row(
                position,
                "swap",
                maker,
                sender,
                want_asset,
                want_amount,
            ));
            rows.swaps.push(SwapRow {
                offer_id: *offer.id().as_bytes(),
                position,
                tx_id: tx_id.0,
                maker,
                taker: sender,
                give_asset,
                give_amount,
                want_asset,
                want_amount,
            });
        }
        _ => return Ok(None),
    }
    rows.named
        .extend(named.into_iter().map(|asset| (position, asset)));
    Ok(Some(derived))
}

fn plain(kind: &'static str, address: [u8; 32]) -> Op {
    Op {
        kind,
        address,
        change: None,
        related: None,
    }
}

/// The assets a transaction of the ledger group (a transfer, a burn or an issue) names, for the
/// asset's history on a network where the asset layer is in force.
pub fn named_by_body(position: u32, transaction: &Transaction<Operation>) -> Vec<(u32, [u8; 32])> {
    match &transaction.unsigned().operation {
        Operation::GenesisIssue(body) => vec![(position, body.asset_id)],
        Operation::Transfer(body) => vec![(position, body.asset_id)],
        Operation::Burn(body) => vec![(position, body.asset_id)],
        _ => Vec::new(),
    }
}

/// The asset id of `bytes`.
pub fn asset_of(bytes: [u8; 32]) -> AssetId {
    AssetId::from_bytes(bytes)
}
