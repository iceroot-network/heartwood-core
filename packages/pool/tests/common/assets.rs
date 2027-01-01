//! The chain with every switch of the asset release on: its values, a world on it, and the pool
//! context of a block after its tip.

use std::sync::OnceLock;

use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TransactionId};
use heartwood_crypto::{Milestones, Params};
use heartwood_pool::{Pool, PoolContext};
use heartwood_primitives::Hrp;
use heartwood_state::ApplyContext;
use heartwood_state::finality::stall::Pause;
use heartwood_transactions::pool_query::{SlotBounds, tx_rules};

use super::{POLICY, World, entry};

const FULL: &str = r#"{"milestones": [
    {"height": 1, "activeValidators": 1, "blockTime": 8, "block.headerVersions": [1],
     "transaction.formats": [1], "feeBasisPoints": 9000, "block.maxTransactions": 150,
     "block.maxPayload": 4194304, "block.maxTransactionBytes": 32768,
     "validator.revokeDelay": 5, "names.listVersion": 1, "burn.minimumAmount": "20000000000000000",
     "dynamicFees.minFee": "31250000000000", "dynamicFees.witnessAllowance": {"ml-dsa-65": 3000},
     "dynamicFees.addonBytes": {"transfer": 85, "assetCreate": 2400000, "assetMetadataUpdate": 32000,
       "authorityPropose": 32000, "authorityAccept": 32000, "authorityCancel": 32000,
       "authorityRenounce": 32000, "assetExit": 0, "timeLockTransfer": 32000, "timeLockClaim": 0,
       "htlcLock": 32000, "htlcClaim": 0, "htlcRefund": 0, "swap": 0},
     "seedbed.assets": true, "seedbed.timeLocks": true, "seedbed.htlc": true, "seedbed.swaps": true,
     "timeLocks.maxEntries": 256, "timeLocks.minEntryWholeUnits": 1, "htlc.minLockBlocks": 10}
]}"#;

pub const UNIT: u128 = 1_000_000;
/// The slot of the tip, and the pool's clock.
pub const TIP_SLOT: u32 = 100;
pub const CLOCK: u32 = 102;

pub fn full() -> &'static Milestones {
    static M: OnceLock<Milestones> = OnceLock::new();
    M.get_or_init(|| Milestones::load(FULL, Hrp::Tice).expect("milestones"))
}

/// A world on the chain with every switch on, whose ledger holds the asset layer and the escrow.
pub fn world() -> World {
    let mut world = World {
        milestones: full(),
        rules: tx_rules(full().at(2)),
        ..World::new()
    };
    world.ledger.activate_assets(1).expect("the asset layer");
    world.ledger.activate_escrow(1).expect("the escrow");
    world
}

/// The pool context for the block after the tip: the slots of admission (the pool's clock at
/// `clock`), or those of the collation when `collation` names the highest slot a forger can sign
/// for.
pub fn context<'a>(
    world: &'a mut World,
    clock: u32,
    collation: Option<u32>,
    finalized: Option<u32>,
    pause: Pause,
) -> PoolContext<'a> {
    let params: &Params = world.milestones.at(world.tip + 1);
    let slots = match collation {
        Some(bound) => SlotBounds::for_collation(TIP_SLOT, bound),
        None => SlotBounds::for_admission(TIP_SLOT, clock),
    };
    PoolContext {
        apply: ApplyContext {
            height: world.tip + 1,
            params,
            scope: &world.scope,
            policy: &POLICY,
            slot: slots.claim,
            finalized_height: finalized,
        },
        slots,
        ledger: &mut world.ledger,
        online: &world.online,
        pause,
        finality: None,
    }
}

pub fn post_in(
    pool: &mut Pool,
    ctx: &mut PoolContext<'_>,
    transaction: &Transaction<Operation>,
) -> Result<TransactionId, heartwood_pool::Refused> {
    let result = pool.add_batch(&[entry(transaction)], ctx).expect("a batch");
    match result.accepted.first() {
        Some(id) => Ok(*id),
        None => Err(result.refused.into_iter().next().expect("a refusal")),
    }
}
