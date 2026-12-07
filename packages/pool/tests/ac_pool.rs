//! The pool of the asset release: time-locked transactions judged at the slot of their rule and
//! evicted as the slot moves, the collation's bound (`docs/spec/assets.md` section 13: no
//! transaction admitted under the earliest slot enters a block whose actual slot refuses it),
//! hash time-locked claims and refunds as the finalized height moves, the pause filter, and the
//! reservation of a maker's next nonce by a pending swap.
//!
//! Every transaction is made with the production builders and signed with a real key, and judged
//! by the real rules on a ledger that holds the asset layer and the escrow. Nothing is altered
//! after it is built.

mod common;

use std::sync::OnceLock;

use common::*;
use heartwood_crypto::assets::{EscrowId, SwapOffer, hash_lock};
use heartwood_crypto::transactions::builders::Builder;
use heartwood_crypto::transactions::public_key_of;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{MemberKey, Transaction, TransactionId};
use heartwood_crypto::{Milestones, Params};
use heartwood_pool::revalidate::finality::htlcs_dropped;
use heartwood_pool::revalidate::slot::time_locks_dropped;
use heartwood_pool::revalidate::swap::swaps_dropped;
use heartwood_pool::{Entry, Pool, PoolContext};
use heartwood_primitives::mldsa::MlDsaSeed;
use heartwood_primitives::{Address, Amount, AnySecretKey, AssetId, Hrp};
use heartwood_state::ApplyContext;
use heartwood_state::finality::stall::Pause;
use heartwood_transactions::pool_query::{SlotBounds, judge_unsigned, tx_rules};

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

const UNIT: u128 = 1_000_000;
/// The slot of the tip, and the pool's clock.
const TIP_SLOT: u32 = 100;
const CLOCK: u32 = 102;

fn full() -> &'static Milestones {
    static M: OnceLock<Milestones> = OnceLock::new();
    M.get_or_init(|| Milestones::load(FULL, Hrp::Tice).expect("milestones"))
}

/// A world on the chain with every switch on, whose ledger holds the asset layer and the escrow.
fn world() -> World {
    let mut world = World {
        milestones: full(),
        rules: tx_rules(full().at(2)),
        ..World::new()
    };
    world.ledger.activate_assets(1).expect("the asset layer");
    world.ledger.activate_escrow(1).expect("the escrow");
    world
}

/// The creation of an asset by `creator` (funded here) with the supply credited to the creator and
/// `1,000 units` to each of `holders`; confirmed on the ledger. The asset's id.
fn create_asset(world: &mut World, creator: &Actor, holders: &[&Actor]) -> AssetId {
    world.fund(creator.address, 1_000 * ONE_ROOT);
    let distribution: Vec<(Address, u128)> = holders
        .iter()
        .map(|holder| (holder.address, 1_000 * UNIT))
        .collect();
    let creation = world.tx(creator, 1, &|b| {
        b.asset_create(
            "Test asset",
            "TST",
            6,
            1_000_000 * UNIT,
            None,
            &distribution,
        )
        .expect("a creation")
    });
    world.confirm(&creation).expect("the creation");
    *world
        .ledger
        .assets()
        .expect("the layer")
        .iter()
        .next()
        .expect("one asset")
        .0
}

/// The pool context for the block after the tip: the slots of admission (the pool's clock at
/// `clock`), or those of the collation when `collation` names the highest slot a forger can sign
/// for.
fn context<'a>(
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

fn post_in(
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

/// A time-locked transfer of `asset` by `who`, one entry of two units to `to`, unlocking at `slot`.
fn lock_transfer(
    world: &World,
    who: &Actor,
    asset: AssetId,
    to: Address,
    unlock: u32,
) -> Transaction<Operation> {
    world.tx(who, 1, &|b| {
        b.time_lock_transfer(asset, &[(to, 2 * UNIT, unlock)])
            .expect("a time-locked transfer")
    })
}

#[test]
fn a_time_locked_transfer_is_judged_at_the_clock_and_evicted_when_the_slot_reaches_its_unlock() {
    let mut world = world();
    let (creator, a, b, c, to) = (
        Actor::new(),
        Actor::new(),
        Actor::new(),
        Actor::new(),
        Actor::new(),
    );
    let asset = create_asset(&mut world, &creator, &[&a, &b, &c]);
    for actor in [&a, &b, &c] {
        world.fund(actor.address, 10 * ONE_ROOT);
    }
    let dir = TempDir::new("ac-pool-time-lock");
    let mut pool = pool_in(&dir, |_| {});
    let far = lock_transfer(&world, &a, asset, to.address, 200);
    let edge = lock_transfer(&world, &b, asset, to.address, CLOCK);
    let near = lock_transfer(&world, &c, asset, to.address, CLOCK + 1);
    {
        let mut ctx = context(&mut world, CLOCK, None, None, Pause::Free);
        assert!(post_in(&mut pool, &mut ctx, &far).is_ok());
        // An unlock slot that is not after the clock's slot is refused with its code.
        let refused = post_in(&mut pool, &mut ctx, &edge).expect_err("not in the future");
        assert_eq!(refused.refusal.reason, "unlock_not_in_future");
        assert!(post_in(&mut pool, &mut ctx, &near).is_ok());
    }
    assert_eq!(pool.size(), 2);
    // The clock reaches the near entry's unlock slot: the clean-up evicts it with the rule's code
    // and leaves the far one.
    let changes = {
        let mut ctx = context(&mut world, CLOCK + 1, None, None, Pause::Free);
        pool.clean_up(&mut ctx).expect("a clean-up")
    };
    assert_eq!(time_locks_dropped(&changes), vec![near.id()]);
    assert_eq!(changes.dropped, vec![(near.id(), "unlock_not_in_future")]);
    assert!(pool.contains(&far.id()) && !pool.contains(&near.id()));
}

#[test]
fn the_collation_leaves_out_a_transfer_that_the_forgers_latest_slot_would_refuse_and_keeps_it() {
    let mut world = world();
    let (creator, x, y, to) = (Actor::new(), Actor::new(), Actor::new(), Actor::new());
    let asset = create_asset(&mut world, &creator, &[&x, &y]);
    world.fund(x.address, 10 * ONE_ROOT);
    world.fund(y.address, 10 * ONE_ROOT);
    let dir = TempDir::new("ac-pool-collation");
    let mut pool = pool_in(&dir, |_| {});
    let early = lock_transfer(&world, &x, asset, to.address, 105);
    let late = lock_transfer(&world, &y, asset, to.address, 500);
    {
        let mut ctx = context(&mut world, CLOCK, None, None, Pause::Free);
        assert!(post_in(&mut pool, &mut ctx, &early).is_ok());
        assert!(post_in(&mut pool, &mut ctx, &late).is_ok());
    }
    // The forger can sign up to slot 110 in this round: the early entry (unlock 105) would be
    // refused by a block there, so it is left out of the candidate and stays in the pool.
    let bound = 110;
    let collated = {
        let mut ctx = context(&mut world, CLOCK, Some(bound), None, Pause::Free);
        pool.collate(&mut ctx, &[]).expect("a collation")
    };
    assert_eq!(collated.candidates, vec![late.bytes().to_vec()]);
    assert!(collated.removed.is_empty());
    assert!(pool.contains(&early.id()), "left out, not evicted");
    // The property of section 13: a candidate is valid in a block at every slot the forger can
    // sign for; the one left out is refused in a block at the bound.
    let params = world.milestones.at(world.tip + 1);
    for slot in TIP_SLOT + 1..=bound {
        let at = ApplyContext {
            height: world.tip + 1,
            params,
            scope: &world.scope,
            policy: &POLICY,
            slot,
            finalized_height: None,
        };
        assert!(
            judge_unsigned(&at, &world.ledger, &late).is_ok(),
            "the candidate is valid at slot {slot}"
        );
        let verdict = judge_unsigned(&at, &world.ledger, &early);
        assert_eq!(
            verdict.is_ok(),
            slot < 105,
            "the left-out entry at slot {slot}"
        );
    }
}

/// A hash-locked lock of `asset` by `locker`, confirmed on the ledger: the entry's id.
fn confirmed_lock(
    world: &mut World,
    locker: &Actor,
    nonce: u64,
    asset: AssetId,
    to: Address,
    hash: [u8; 32],
    expiry: u32,
) -> EscrowId {
    let lock = world.tx(locker, nonce, &|b| {
        b.htlc_lock(asset, to, 3 * UNIT, hash, expiry)
            .expect("a lock")
    });
    world.confirm(&lock).expect("the lock");
    EscrowId::htlc(&lock.id())
}

#[test]
fn a_hash_lock_claim_is_evicted_when_its_expiry_becomes_final_and_the_refund_is_then_taken() {
    let mut world = world();
    let (creator, locker, claimant, to) = (Actor::new(), Actor::new(), Actor::new(), Actor::new());
    let asset = create_asset(&mut world, &creator, &[&locker]);
    world.fund(locker.address, 10 * ONE_ROOT);
    world.fund(claimant.address, 10 * ONE_ROOT);
    let secret = [7_u8; 32];
    let expiry = 120;
    let escrow = confirmed_lock(
        &mut world,
        &locker,
        1,
        asset,
        to.address,
        hash_lock(&secret),
        expiry,
    );
    let dir = TempDir::new("ac-pool-htlc");
    let mut pool = pool_in(&dir, |_| {});
    let claim = world.tx(&claimant, 1, &|b| {
        b.htlc_claim(asset, escrow, secret).expect("a claim")
    });
    let refund = world.tx(&locker, 2, &|b| {
        b.htlc_refund(asset, escrow).expect("a refund")
    });
    {
        // The tip's finalized height is below the expiry: the claim is valid, the refund is not.
        let mut ctx = context(&mut world, CLOCK, None, Some(expiry - 1), Pause::Free);
        assert!(post_in(&mut pool, &mut ctx, &claim).is_ok());
        let refused = post_in(&mut pool, &mut ctx, &refund).expect_err("not expired yet");
        assert_eq!(refused.refusal.reason, "htlc_not_expired");
    }
    // The expiry becomes final at the new tip: the claim is evicted with its code, and the refund
    // is now taken.
    let changes = {
        let mut ctx = context(&mut world, CLOCK, None, Some(expiry), Pause::Free);
        pool.clean_up(&mut ctx).expect("a clean-up")
    };
    assert_eq!(htlcs_dropped(&changes), vec![claim.id()]);
    assert_eq!(changes.dropped, vec![(claim.id(), "htlc_expired")]);
    let mut ctx = context(&mut world, CLOCK, None, Some(expiry), Pause::Free);
    assert!(post_in(&mut pool, &mut ctx, &refund).is_ok());
}

#[test]
fn in_a_pause_the_pool_takes_only_the_hash_lock_claim_and_refund_of_the_asset_kinds() {
    let mut world = world();
    let (creator, locker, claimant, other, to) = (
        Actor::new(),
        Actor::new(),
        Actor::new(),
        Actor::new(),
        Actor::new(),
    );
    let asset = create_asset(&mut world, &creator, &[&locker, &other]);
    for actor in [&locker, &claimant, &other] {
        world.fund(actor.address, 10 * ONE_ROOT);
    }
    let secret = [9_u8; 32];
    let escrow = confirmed_lock(
        &mut world,
        &locker,
        1,
        asset,
        to.address,
        hash_lock(&secret),
        200,
    );
    let dir = TempDir::new("ac-pool-pause");
    let mut pool = pool_in(&dir, |_| {});
    let claim = world.tx(&claimant, 1, &|b| {
        b.htlc_claim(asset, escrow, secret).expect("a claim")
    });
    let time_lock = lock_transfer(&world, &other, asset, to.address, 300);
    let asset_transfer = world.tx(&other, 1, &|b| {
        b.transfer_asset(asset, &[(to.address, Amount::new(UNIT))])
            .expect("a transfer of the asset")
    });
    let mut ctx = context(&mut world, CLOCK, None, Some(10), Pause::Paused);
    for refused in [&time_lock, &asset_transfer] {
        let verdict = post_in(&mut pool, &mut ctx, refused).expect_err("paused");
        assert_eq!(verdict.refusal.reason, "paused");
    }
    // The claim is of the pause list: it goes on to its own rules and is taken.
    assert!(post_in(&mut pool, &mut ctx, &claim).is_ok());
}

/// An offer of `maker` that gives `give` of `give_asset` for `want` of ROOT, and the witness the
/// maker's key gives it (the maker's key is on chain, so none is carried).
fn offer(maker: &Actor, give_asset: AssetId, want: u128, nonce: u64) -> SwapOffer {
    SwapOffer::new(
        maker.address,
        give_asset,
        10 * UNIT,
        AssetId::ROOT,
        want,
        1_000,
        nonce,
    )
    .expect("an offer")
}

fn swap_by(
    world: &World,
    taker: &Actor,
    maker: &Actor,
    offer: &SwapOffer,
    extra_fee: u128,
) -> Transaction<Operation> {
    let builder = Builder::new(taker.address, 1, Amount::new(0), &world.scope, &world.rules);
    let witness = builder
        .sign_offer(
            offer,
            &[MemberKey {
                member: 0,
                secret: &maker.secret,
            }],
            false,
        )
        .expect("the offer's witness");
    let floor = world
        .make(taker.address, 1, &[(0, &taker.secret)], None, &|b| {
            b.swap(*offer, witness.clone()).expect("a swap")
        })
        .unsigned()
        .fee;
    world.make(
        taker.address,
        1,
        &[(0, &taker.secret)],
        Some(floor + extra_fee),
        &|b| b.swap(*offer, witness.clone()).expect("a swap"),
    )
}

#[test]
fn a_pending_swap_reserves_its_makers_next_nonce_and_the_makers_own_transaction_cancels_it() {
    let mut world = world();
    let (maker, t1, t2, t3, t4) = (
        Actor::new(),
        Actor::new(),
        Actor::new(),
        Actor::new(),
        Actor::new(),
    );
    let asset = create_asset(&mut world, &maker, &[]);
    for taker in [&t1, &t2, &t3, &t4] {
        world.fund(taker.address, 100 * ONE_ROOT);
    }
    let nonce = world.nonce(maker.address);
    let first = offer(&maker, asset, ONE_ROOT, nonce);
    let other = offer(&maker, asset, 2 * ONE_ROOT, nonce);
    let dir = TempDir::new("ac-pool-swap");
    let mut pool = pool_in(&dir, |_| {});
    let s1 = swap_by(&world, &t1, &maker, &first, 0);
    let s2 = swap_by(&world, &t2, &maker, &other, 0);
    let s3 = swap_by(&world, &t3, &maker, &first, 1_000);
    let s4 = swap_by(&world, &t4, &maker, &first, 0);
    let own = world.transfer(
        &maker,
        world.nonce(maker.address) + 1,
        Address::from_bytes([0xaa; 32]),
        7,
    );
    let mut ctx = context(&mut world, CLOCK, None, Some(10), Pause::Free);
    assert!(post_in(&mut pool, &mut ctx, &s1).is_ok());
    // Another offer of the same maker, and the same offer at the same fee, are refused.
    let refused = post_in(&mut pool, &mut ctx, &s2).expect_err("reserved");
    assert_eq!(refused.refusal.reason, "nonce_reserved");
    let refused = post_in(&mut pool, &mut ctx, &s4).expect_err("reserved");
    assert_eq!(refused.refusal.reason, "nonce_reserved");
    // The same offer at a higher fee replaces the reserved swap.
    let result = pool.add_batch(&[entry(&s3)], &mut ctx).expect("a batch");
    assert_eq!(result.accepted, vec![s3.id()]);
    assert_eq!(result.evicted, vec![s1.id()]);
    assert!(!pool.contains(&s1.id()) && pool.contains(&s3.id()));
    // The maker's own transaction cancels the swap that reserves its nonce.
    let result = pool.add_batch(&[entry(&own)], &mut ctx).expect("a batch");
    assert_eq!(result.accepted, vec![own.id()]);
    assert_eq!(result.evicted, vec![s3.id()]);
    // With the maker's transaction pending, no swap on the maker is taken.
    let refused = post_in(&mut pool, &mut ctx, &s2).expect_err("the maker has a transaction");
    assert_eq!(refused.refusal.reason, "nonce_reserved");
}

#[test]
fn a_thousand_takers_of_one_makers_offer_leave_one_swap_and_a_higher_fee_takes_its_place() {
    let mut world = world();
    let maker = Actor::new();
    let asset = create_asset(&mut world, &maker, &[]);
    // `Actor::new` runs the verifier's self-test each time: run it once, then make the keys.
    let _ = Actor::new();
    let takers: Vec<Actor> = (0..1_000)
        .map(|_| {
            let secret = AnySecretKey::MlDsa65(MlDsaSeed::generate().expect("a seed"));
            Actor {
                address: Address::from_public_key(&public_key_of(&secret)),
                secret,
            }
        })
        .collect();
    for taker in &takers {
        world.fund(taker.address, 10 * ONE_ROOT);
    }
    let nonce = world.nonce(maker.address);
    let one = offer(&maker, asset, ONE_ROOT, nonce);
    let swaps: Vec<Transaction<Operation>> = takers
        .iter()
        .map(|taker| swap_by(&world, taker, &maker, &one, 0))
        .collect();
    let bumped = swap_by(&world, &takers[1], &maker, &one, 5_000);
    let own = world.transfer(
        &maker,
        world.nonce(maker.address) + 1,
        Address::from_bytes([0xaa; 32]),
        7,
    );
    let dir = TempDir::new("ac-pool-flood");
    let mut pool = pool_in(&dir, |_| {});
    let mut accepted = 0;
    let mut refused = 0;
    {
        let mut ctx = context(&mut world, CLOCK, None, Some(10), Pause::Free);
        for chunk in swaps.chunks(40) {
            let batch: Vec<Entry> = chunk.iter().map(entry).collect();
            let result = pool.add_batch(&batch, &mut ctx).expect("a batch");
            accepted += result.accepted.len();
            for each in &result.refused {
                assert_eq!(each.refusal.reason, "nonce_reserved");
                refused += 1;
            }
        }
    }
    assert_eq!((accepted, refused), (1, 999));
    assert_eq!(pool.size(), 1);
    // A griefing taker that outbids the pending swap takes the reservation, once per fee step: the
    // pool still holds one swap for the maker.
    {
        let mut ctx = context(&mut world, CLOCK, None, Some(10), Pause::Free);
        let result = pool
            .add_batch(&[entry(&bumped)], &mut ctx)
            .expect("a batch");
        assert_eq!(result.accepted, vec![bumped.id()]);
        assert_eq!(pool.size(), 1);
    }
    // The tip moves and the maker's nonce with it: the swap is evicted with the rule's code and the
    // reservation is free again.
    world
        .confirm(&own)
        .expect("the maker's transaction is confirmed");
    let changes = {
        let mut ctx = context(&mut world, CLOCK, None, Some(10), Pause::Free);
        pool.clean_up(&mut ctx).expect("a clean-up")
    };
    assert_eq!(swaps_dropped(&changes).len(), 1);
    assert_eq!(pool.size(), 0);
}

#[test]
fn a_higher_fee_swap_for_the_same_offer_at_a_full_pool_replaces_without_evicting_another() {
    let mut world = world();
    let (maker, t1, t3, other, third) = (
        Actor::new(),
        Actor::new(),
        Actor::new(),
        Actor::new(),
        Actor::new(),
    );
    let asset = create_asset(&mut world, &maker, &[]);
    for taker in [&t1, &t3, &other] {
        world.fund(taker.address, 100 * ONE_ROOT);
    }
    let first = offer(&maker, asset, ONE_ROOT, world.nonce(maker.address));
    let s1 = swap_by(&world, &t1, &maker, &first, 0);
    let s3 = swap_by(&world, &t3, &maker, &first, 1_000);
    let unrelated = world.transfer(&other, 1, third.address, 7);
    assert!(unrelated.unsigned().fee < s3.unsigned().fee);
    let dir = TempDir::new("ac-pool-swap-full");
    let mut pool = pool_in(&dir, |options| options.max_transactions_in_pool = 2);
    let mut ctx = context(&mut world, CLOCK, None, Some(10), Pause::Free);
    assert!(post_in(&mut pool, &mut ctx, &unrelated).is_ok());
    assert!(post_in(&mut pool, &mut ctx, &s1).is_ok());
    // The pool is full; the replacement takes one entry and gives one back.
    let result = pool.add_batch(&[entry(&s3)], &mut ctx).expect("a batch");
    assert_eq!(result.accepted, vec![s3.id()]);
    assert_eq!(result.evicted, vec![s1.id()]);
    assert!(pool.contains(&unrelated.id()) && pool.contains(&s3.id()));
}

#[test]
fn the_makers_own_transaction_cancels_its_swap_at_a_full_pool_without_a_fee_above_the_lowest() {
    let mut world = world();
    let (maker, t1) = (Actor::new(), Actor::new());
    let asset = create_asset(&mut world, &maker, &[]);
    world.fund(t1.address, 100 * ONE_ROOT);
    let first = offer(&maker, asset, ONE_ROOT, world.nonce(maker.address));
    let s1 = swap_by(&world, &t1, &maker, &first, 5_000);
    let own = world.transfer(
        &maker,
        world.nonce(maker.address) + 1,
        Address::from_bytes([0xaa; 32]),
        7,
    );
    assert!(own.unsigned().fee < s1.unsigned().fee);
    let dir = TempDir::new("ac-pool-swap-cancel-full");
    let mut pool = pool_in(&dir, |options| options.max_transactions_in_pool = 1);
    let mut ctx = context(&mut world, CLOCK, None, Some(10), Pause::Free);
    assert!(post_in(&mut pool, &mut ctx, &s1).is_ok());
    let result = pool.add_batch(&[entry(&own)], &mut ctx).expect("a batch");
    assert_eq!(result.accepted, vec![own.id()]);
    assert_eq!(result.evicted, vec![s1.id()]);
}

/// Distinct creators hand `holders` one asset each: `count` assets in all.
fn many_assets(world: &mut World, count: usize, holders: &[&Actor]) {
    for _ in 0..count {
        let creator = Actor::new();
        let _ = create_asset(world, &creator, holders);
    }
}

#[test]
fn a_transaction_that_touches_too_many_balance_rows_is_refused_and_left_out_of_the_collation() {
    let mut world = world();
    let (sender, h1, h2) = (Actor::new(), Actor::new(), Actor::new());
    // `h1` and `h2` hold three assets each (no ROOT), the sender holds ROOT only.
    many_assets(&mut world, 3, &[&h1, &h2]);
    world.fund(sender.address, 10 * ONE_ROOT);
    let dir = TempDir::new("ac-pool-rows");
    let mut pool = pool_in(&dir, |options| options.max_touched_balance_rows = 5);
    let wide = world.tx(&sender, 1, &|b| {
        b.transfer(&[(h1.address, Amount::new(7)), (h2.address, Amount::new(7))])
            .expect("a transfer")
    });
    let narrow = world.tx(&sender, 1, &|b| {
        b.transfer(&[(h1.address, Amount::new(7))])
            .expect("a transfer")
    });
    {
        // 1 + 3 + 3 rows are touched: over the budget of 5. One recipient is 1 + 3: within it.
        let mut ctx = context(&mut world, CLOCK, None, Some(10), Pause::Free);
        let refused = post_in(&mut pool, &mut ctx, &wide).expect_err("too many rows");
        assert_eq!(refused.refusal.reason, "too_many_balance_rows");
        assert!(!refused.refusal.attributable);
        assert!(post_in(&mut pool, &mut ctx, &narrow).is_ok());
    }
    // Two more assets reach `h1`: the same transaction now touches 1 + 5 rows, and the collation
    // leaves it out and removes it.
    many_assets(&mut world, 2, &[&h1]);
    let collated = {
        let mut ctx = context(&mut world, CLOCK, None, Some(10), Pause::Free);
        pool.collate(&mut ctx, &[]).expect("a collation")
    };
    assert!(collated.candidates.is_empty());
    assert_eq!(collated.removed, vec![narrow.id()]);
    assert_eq!(pool.size(), 0);
}

/// A claim of the time-locked `escrow` by `claimant`, paying `fee`.
fn time_claim(
    world: &World,
    claimant: &Actor,
    asset: AssetId,
    escrow: EscrowId,
    fee: u128,
) -> Transaction<Operation> {
    world.make(
        claimant.address,
        1,
        &[(0, &claimant.secret)],
        Some(fee),
        &|b| b.time_lock_claim(asset, &[escrow]).expect("a claim"),
    )
}

#[test]
fn one_pending_claim_per_escrow_entry_and_a_higher_fee_replaces_it() {
    let mut world = world();
    let (creator, locker, to) = (Actor::new(), Actor::new(), Actor::new());
    let asset = create_asset(&mut world, &creator, &[&locker]);
    world.fund(locker.address, 10 * ONE_ROOT);
    let lock = lock_transfer(&world, &locker, asset, to.address, 50);
    world.confirm(&lock).expect("the lock");
    let entry_id = EscrowId::time_lock(&lock.id(), 0);
    let (c1, c2, c3) = (Actor::new(), Actor::new(), Actor::new());
    for claimant in [&c1, &c2, &c3] {
        world.fund(claimant.address, 10 * ONE_ROOT);
    }
    let floor = world.tx(&c1, 1, &|b| {
        b.time_lock_claim(asset, &[entry_id]).expect("a claim")
    });
    let f = floor.unsigned().fee;
    let first = time_claim(&world, &c1, asset, entry_id, f);
    let same = time_claim(&world, &c2, asset, entry_id, f);
    let higher = time_claim(&world, &c3, asset, entry_id, 2 * f);
    let dir = TempDir::new("ac-pool-claims");
    let mut pool = pool_in(&dir, |_| {});
    let mut ctx = context(&mut world, CLOCK, None, Some(10), Pause::Free);
    assert!(post_in(&mut pool, &mut ctx, &first).is_ok());
    let refused = post_in(&mut pool, &mut ctx, &same).expect_err("one claim per entry");
    assert_eq!(refused.refusal.reason, "escrow_claim_pending");
    let result = pool
        .add_batch(&[entry(&higher)], &mut ctx)
        .expect("a batch");
    assert_eq!(result.accepted, vec![higher.id()]);
    assert_eq!(result.evicted, vec![first.id()]);
    assert!(pool.contains(&higher.id()) && !pool.contains(&first.id()));
}

#[test]
fn one_pending_hash_lock_claim_per_entry_and_a_higher_fee_replaces_it() {
    let mut world = world();
    let (creator, locker, to) = (Actor::new(), Actor::new(), Actor::new());
    let asset = create_asset(&mut world, &creator, &[&locker]);
    world.fund(locker.address, 10 * ONE_ROOT);
    let secret = [5_u8; 32];
    let escrow = confirmed_lock(
        &mut world,
        &locker,
        1,
        asset,
        to.address,
        hash_lock(&secret),
        500,
    );
    let (c1, c2, c3) = (Actor::new(), Actor::new(), Actor::new());
    for claimant in [&c1, &c2, &c3] {
        world.fund(claimant.address, 10 * ONE_ROOT);
    }
    let claim = |who: &Actor, fee: Option<u128>| {
        world.make(who.address, 1, &[(0, &who.secret)], fee, &|b| {
            b.htlc_claim(asset, escrow, secret).expect("a claim")
        })
    };
    let first = claim(&c1, None);
    let f = first.unsigned().fee;
    let same = claim(&c2, Some(f));
    let higher = claim(&c3, Some(2 * f));
    let dir = TempDir::new("ac-pool-htlc-claims");
    let mut pool = pool_in(&dir, |_| {});
    let mut ctx = context(&mut world, CLOCK, None, Some(10), Pause::Free);
    assert!(post_in(&mut pool, &mut ctx, &first).is_ok());
    let refused = post_in(&mut pool, &mut ctx, &same).expect_err("one claim per entry");
    assert_eq!(refused.refusal.reason, "escrow_claim_pending");
    let result = pool
        .add_batch(&[entry(&higher)], &mut ctx)
        .expect("a batch");
    assert_eq!(result.accepted, vec![higher.id()]);
    assert_eq!(result.evicted, vec![first.id()]);
}

/// [`swap_by`] at `nonce`.
fn swap_at(
    world: &World,
    taker: &Actor,
    maker: &Actor,
    offer: &SwapOffer,
    nonce: u64,
    extra_fee: u128,
) -> Transaction<Operation> {
    let builder = Builder::new(
        taker.address,
        nonce,
        Amount::new(0),
        &world.scope,
        &world.rules,
    );
    let witness = builder
        .sign_offer(
            offer,
            &[MemberKey {
                member: 0,
                secret: &maker.secret,
            }],
            false,
        )
        .expect("the offer's witness");
    let make = |fee| {
        world.make(taker.address, nonce, &[(0, &taker.secret)], fee, &|b| {
            b.swap(*offer, witness.clone()).expect("a swap")
        })
    };
    let floor = make(None).unsigned().fee;
    make(Some(floor + extra_fee))
}

#[test]
fn a_swap_behind_another_transaction_of_its_taker_neither_reserves_nor_replaces() {
    let mut world = world();
    let (maker, t1, t2, t3) = (Actor::new(), Actor::new(), Actor::new(), Actor::new());
    let asset = create_asset(&mut world, &maker, &[]);
    for taker in [&t1, &t2, &t3] {
        world.fund(taker.address, 100 * ONE_ROOT);
    }
    let one = offer(&maker, asset, ONE_ROOT, world.nonce(maker.address));
    let s1 = swap_by(&world, &t1, &maker, &one, 0);
    let ahead = world.transfer(&t2, 1, Address::from_bytes([0xaa; 32]), 7);
    // The fee is above the held swap's by more than the account key the held one carries.
    let behind = swap_at(&world, &t2, &maker, &one, 2, ONE_ROOT / 10);
    let first = swap_by(&world, &t3, &maker, &one, 2_000);
    let dir = TempDir::new("ac-pool-swap-first");
    let mut pool = pool_in(&dir, |_| {});
    let mut ctx = context(&mut world, CLOCK, None, Some(10), Pause::Free);
    assert!(post_in(&mut pool, &mut ctx, &s1).is_ok());
    assert!(post_in(&mut pool, &mut ctx, &ahead).is_ok());
    // Not the taker's first pending transaction: refused, and the held swap stays.
    let refused = post_in(&mut pool, &mut ctx, &behind).expect_err("not first");
    assert_eq!(refused.refusal.reason, "nonce_reserved");
    assert!(pool.contains(&s1.id()));
    // A swap that is the first of its taker (a taker with nothing pending) replaces as before.
    let result = pool.add_batch(&[entry(&first)], &mut ctx).expect("a batch");
    assert_eq!(result.accepted, vec![first.id()]);
    assert_eq!(result.evicted, vec![s1.id()]);
}
