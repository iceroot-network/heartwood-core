//! Admission: the order of the checks, the fee floor before any signature, nonce order on the
//! sender's view, the attribution of a witness that does not verify, the per-request count, room.

mod common;

use common::*;
use heartwood_crypto::Milestones;
use heartwood_crypto::transactions::types::RotateTarget;
use heartwood_pool::{AddError, Options, PoolCode};
use heartwood_primitives::{Amount, Hrp, KeyRole};
use heartwood_transactions::handlers::transaction::fee_floor;

#[test]
fn a_transfer_is_admitted_and_its_successor_is_judged_on_the_sender_view() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("adm-view");
    let mut pool = pool_in(&dir, |_| {});
    let first = world.transfer(&a, 2, b.address, ONE_ROOT);
    let second = world.transfer(&a, 3, b.address, ONE_ROOT);
    let result = pool
        .add_batch(&[entry(&first), entry(&second)], &mut world.pool_ctx())
        .expect("a batch");
    assert_eq!(result.accepted, vec![first.id(), second.id()]);
    assert_eq!(result.broadcast, result.accepted);
    assert!(result.refused.is_empty() && result.evicted.is_empty());
    assert_eq!(pool.size(), 2);
    assert_eq!(pool.highest_nonce(&a.bytes()), Some(3));
    assert_eq!(
        pool.by_sender(&a.bytes()),
        vec![first.bytes().to_vec(), second.bytes().to_vec()]
    );
    assert_eq!(pool.by_arrival(0, 10), vec![first.id(), second.id()]);
    assert_eq!(pool.get(&first.id()), Some(first.bytes()));
    // The confirmed ledger was lent read-only and still has nothing of the pool's.
    assert_eq!(world.nonce(a.address), 1);
}

#[test]
fn nonce_order_is_strict_and_a_duplicate_is_named() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("adm-nonce");
    let mut pool = pool_in(&dir, |_| {});
    // Nonce 4 while the account is at 1 and the pool holds nothing: a gap.
    let gap = world.transfer(&a, 4, b.address, ONE_ROOT);
    let refused = post(&mut pool, &mut world, &gap).expect_err("a gap");
    assert_eq!(refused.refusal.code, PoolCode::Apply);
    assert_eq!(refused.refusal.reason, "bad_nonce");
    assert!(!refused.refusal.attributable);
    assert_eq!(refused.id, Some(gap.id()));
    let two = world.transfer(&a, 2, b.address, ONE_ROOT);
    post(&mut pool, &mut world, &two).expect("nonce 2");
    // The same bytes again.
    let again = post(&mut pool, &mut world, &two);
    assert_eq!(reason(&again), Some("already_in_pool"));
    assert_eq!(again.unwrap_err().refusal.code, PoolCode::Duplicate);
    // Another transaction at the same nonce: the sender's next nonce is 3.
    let other = world.transfer(&a, 2, b.address, 2 * ONE_ROOT);
    assert_eq!(
        reason(&post(&mut pool, &mut world, &other)),
        Some("bad_nonce")
    );
    // Nonce 4 now has its predecessor in the pool.
    let four = world.transfer(&a, 3, b.address, ONE_ROOT);
    post(&mut pool, &mut world, &four).expect("nonce 3");
    assert_eq!(pool.size(), 2);
    // An account that has never been credited can send only a first transaction.
    let stranger = Actor::new();
    let late = world.transfer(&stranger, 2, b.address, 1);
    assert_eq!(
        reason(&post(&mut pool, &mut world, &late)),
        Some("bad_nonce")
    );
}

#[test]
fn the_fee_floor_is_judged_before_any_signature() {
    let mut world = World::new();
    let (a, b, stranger) = (Actor::new(), Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("adm-floor");
    let mut pool = pool_in(&dir, |_| {});
    let floor = fee_floor(&world.apply_ctx(), &world.transfer(&a, 2, b.address, 1)).expect("floor");
    assert!(floor > 0);
    // Signed by a valid key that is not the account's, and one unit below the floor: the floor
    // answers, so no signature was looked at.
    let low = world.make(
        a.address,
        2,
        &[(0, &stranger.secret)],
        Some(floor - 1),
        &|builder| {
            builder
                .transfer(&[(b.address, Amount::new(7))])
                .expect("a transfer")
        },
    );
    let refused = post(&mut pool, &mut world, &low).expect_err("below the floor");
    assert_eq!(refused.refusal.code, PoolCode::LowFee);
    assert_eq!(refused.refusal.reason, "fee_too_low");
    assert!(!refused.refusal.attributable);
    // The text names the reason once.
    let text = refused.refusal.to_string();
    assert!(text.starts_with("ERR_LOW_FEE: fee_too_low: "), "{text}");
    assert_eq!(text.matches("fee_too_low").count(), 1, "{text}");
    // At the floor the signature is looked at, and the unexpected key does not satisfy the account.
    let wrong = world.make(
        a.address,
        2,
        &[(0, &stranger.secret)],
        Some(floor),
        &|builder| {
            builder
                .transfer(&[(b.address, Amount::new(7))])
                .expect("a transfer")
        },
    );
    let refused = post(&mut pool, &mut world, &wrong).expect_err("a key the account does not hold");
    assert_eq!(refused.refusal.code, PoolCode::BadWitness);
    assert_eq!(refused.refusal.reason, "bad_signature");
    assert!(refused.refusal.attributable);
    assert_eq!(pool.size(), 0);
    // One unit above the floor is admitted: the floor is a minimum.
    let high = world.transfer_with_fee(&a, 2, b.address, floor + 1);
    post(&mut pool, &mut world, &high).expect("above the floor");
}

#[test]
fn zero_floor_operations_pay_nothing_and_a_short_balance_is_named() {
    let mut world = World::new();
    let a = Actor::new();
    world.activate(&a, ONE_ROOT);
    let dir = TempDir::new("adm-zero");
    let mut pool = pool_in(&dir, |_| {});
    let burn = world.make(a.address, 2, &[(0, &a.secret)], Some(0), &|b| {
        b.burn(Amount::new(20_000_000_000_000_000)).expect("a burn")
    });
    post(&mut pool, &mut world, &burn).expect("a burn pays no fee");
    // Below the minimum burn.
    let small = world.make(a.address, 3, &[(0, &a.secret)], Some(0), &|b| {
        b.burn(Amount::new(1)).expect("a burn")
    });
    assert_eq!(
        reason(&post(&mut pool, &mut world, &small)),
        Some("burn_below_minimum")
    );
    // More than the account holds after the pending burn.
    let big = world.transfer(&a, 3, Actor::new().address, ONE_ROOT);
    assert_eq!(
        reason(&post(&mut pool, &mut world, &big)),
        Some("insufficient_balance")
    );
}

#[test]
fn a_witness_judged_under_a_pending_key_change_counts_against_no_one() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("adm-attr");
    let mut pool = pool_in(&dir, |_| {});
    let fresh = key();
    let rotation = world.tx(&a, 2, &|builder| {
        builder
            .key_rotate(
                RotateTarget::Account,
                builder.prove(KeyRole::Account, &fresh).expect("proof"),
            )
            .expect("a rotation")
    });
    post(&mut pool, &mut world, &rotation).expect("a rotation");
    // The next transaction is judged where the new key is in force. Signed by the old key it does
    // not verify there, and nothing is held against whoever sent it: the rotation may land after.
    let old_key = world.transfer(&a, 3, b.address, ONE_ROOT);
    let refused = post(&mut pool, &mut world, &old_key).expect_err("the old key");
    assert_eq!(refused.refusal.code, PoolCode::BadWitness);
    assert!(!refused.refusal.attributable);
    // Signed by the new key it is admitted.
    let new_key = world.make(a.address, 3, &[(0, &fresh)], None, &|builder| {
        builder
            .transfer(&[(b.address, Amount::new(ONE_ROOT))])
            .expect("a transfer")
    });
    post(&mut pool, &mut world, &new_key).expect("the new key");
    assert_eq!(pool.size(), 2);
}

#[test]
fn a_post_is_limited_to_the_per_request_count() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("adm-count");
    let mut pool = pool_in(&dir, |_| {});
    assert_eq!(
        Options::defaults(dir.path(), 2).max_transactions_per_request,
        40
    );
    let one = entry(&world.transfer(&a, 2, b.address, ONE_ROOT));
    let too_many = vec![one.clone(); 41];
    match pool.add_batch(&too_many, &mut world.pool_ctx()) {
        Err(AddError::TooManyEntries { count: 41, max: 40 }) => {}
        other => panic!("{other:?}"),
    }
    assert_eq!(pool.size(), 0);
    // Forty are taken: the first is admitted and the other thirty-nine are duplicates of it.
    let forty = vec![one; 40];
    let result = pool
        .add_batch(&forty, &mut world.pool_ctx())
        .expect("40 entries");
    assert_eq!(result.accepted.len(), 1);
    assert_eq!(result.refused.len(), 39);
    assert!(
        result
            .refused
            .iter()
            .all(|refused| refused.refusal.code == PoolCode::Duplicate)
    );
    assert_eq!(result.refused.first().map(|r| r.index), Some(1));
}

#[test]
fn a_peers_batch_of_forty_is_taken_under_a_lower_per_request_count() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("adm-peer-batch");
    let mut pool = pool_in(&dir, |options| options.max_transactions_per_request = 10);
    let one = entry(&world.transfer(&a, 2, b.address, ONE_ROOT));
    // The node's own submissions keep the count of 10.
    match pool.add_batch(&vec![one.clone(); 11], &mut world.pool_ctx()) {
        Err(AddError::TooManyEntries { count: 11, max: 10 }) => {}
        other => panic!("{other:?}"),
    }
    // A peer's post holds up to 40, the batch every relay posts in, and no more.
    let peer = heartwood_pool::Source::Peer(std::net::IpAddr::from([198, 51, 100, 9]));
    match pool.add_batch_from(peer, &vec![one.clone(); 41], &mut world.pool_ctx()) {
        Err(AddError::TooManyEntries { count: 41, max: 40 }) => {}
        other => panic!("{other:?}"),
    }
    let result = pool
        .add_batch_from(peer, &vec![one; 40], &mut world.pool_ctx())
        .expect("a peer's 40 entries");
    assert_eq!(result.accepted.len(), 1);
    assert_eq!(result.refused.len(), 39);
}

#[test]
fn a_sender_has_a_share_and_the_pool_a_size() {
    let mut world = World::new();
    let (a, b, c) = (Actor::new(), Actor::new(), Actor::new());
    for who in [&a, &b, &c] {
        world.activate(who, 100 * ONE_ROOT);
    }
    let sink = Actor::new().address;
    let floor = fee_floor(&world.apply_ctx(), &world.transfer(&a, 2, sink, 1)).expect("floor");

    // The sender's share: two, the third is valid but has no room; an allowed sender has none.
    let dir = TempDir::new("adm-share");
    let mut pool = pool_in(&dir, |options| options.max_transactions_per_sender = 2);
    for nonce in [2, 3] {
        {
            let t = world.transfer(&a, nonce, sink, 1);
            post(&mut pool, &mut world, &t)
        }
        .expect("room");
    }
    let third = {
        let t = world.transfer(&a, 4, sink, 1);
        post(&mut pool, &mut world, &t)
    }
    .expect_err("no room");
    assert_eq!(third.refusal.code, PoolCode::ExceedsMaxCount);
    assert_eq!(third.refusal.reason, "sender_pool_limit");
    assert!(third.refusal.code.is_excess() && !third.refusal.attributable);
    let dir = TempDir::new("adm-allowed");
    let allowed = a.bytes();
    let mut pool = pool_in(&dir, |options| {
        options.max_transactions_per_sender = 1;
        options.allowed_senders = vec![allowed];
    });
    for nonce in [2, 3, 4] {
        {
            let t = world.transfer(&a, nonce, sink, 1);
            post(&mut pool, &mut world, &t)
        }
        .expect("an allowed sender");
    }

    // The pool's size: at two, a new transaction enters only with a fee above the lowest of the
    // last ones of the other senders, which it evicts.
    let dir = TempDir::new("adm-full");
    let mut pool = pool_in(&dir, |options| options.max_transactions_in_pool = 2);
    let from_a = world.transfer_with_fee(&a, 2, sink, floor);
    let from_b = world.transfer_with_fee(&b, 2, sink, floor + 10);
    post(&mut pool, &mut world, &from_a).expect("room");
    post(&mut pool, &mut world, &from_b).expect("room");
    let same_fee = world.transfer_with_fee(&c, 2, sink, floor);
    let level = post(&mut pool, &mut world, &same_fee).expect_err("the pool is full");
    assert_eq!(level.refusal.code, PoolCode::PoolFull);
    assert!(level.refusal.code.is_excess());
    let from_c = world.transfer_with_fee(&c, 2, sink, floor + 20);
    let result = pool
        .add_batch(&[entry(&from_c)], &mut world.pool_ctx())
        .expect("a batch");
    assert_eq!(result.accepted, vec![from_c.id()]);
    assert_eq!(result.evicted, vec![from_a.id()]);
    assert!(!pool.contains(&from_a.id()));
    assert_eq!(pool.size(), 2);
    // The sender of a pooled transaction never evicts its own: b's next transaction may take the
    // place of the last one of another sender only.
    let own = world.transfer_with_fee(&b, 3, sink, floor + 30);
    let result = pool
        .add_batch(&[entry(&own)], &mut world.pool_ctx())
        .expect("a batch");
    assert_eq!(result.accepted, vec![own.id()]);
    assert_eq!(result.evicted, vec![from_c.id()]);
    assert!(pool.contains(&from_b.id()) && pool.contains(&own.id()));
    assert_eq!(pool.size(), 2);
}

#[test]
fn a_transaction_over_the_size_limit_and_a_pool_that_is_off() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let small = MILESTONES.replace(
        "\"block.maxTransactionBytes\": 32768",
        "\"block.maxTransactionBytes\": 3000",
    );
    world.milestones = Box::leak(Box::new(
        Milestones::load(&small, Hrp::Tice).expect("milestones"),
    ));
    let dir = TempDir::new("adm-size");
    let mut pool = pool_in(&dir, |_| {});
    let transfer = world.transfer(&a, 2, b.address, ONE_ROOT);
    assert!(transfer.len() > 3000);
    let refused = post(&mut pool, &mut world, &transfer).expect_err("too long");
    assert_eq!(refused.refusal.code, PoolCode::TooLarge);
    assert_eq!(refused.refusal.reason, "tx_too_large");
    assert_eq!(refused.id, None);

    world.milestones = milestones();
    let dir = TempDir::new("adm-off");
    let mut pool = pool_in(&dir, |options| options.enabled = false);
    let burn = world.make(a.address, 2, &[(0, &a.secret)], Some(0), &|b| {
        b.burn(Amount::new(20_000_000_000_000_000)).expect("a burn")
    });
    let refused = post(&mut pool, &mut world, &burn).expect_err("a pool that is off");
    assert_eq!(refused.refusal.code, PoolCode::Other);
    assert_eq!(refused.refusal.reason, "pool_disabled");
}

#[test]
fn a_view_is_the_senders_own_and_leaves_nothing_behind() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    world.activate(&b, ONE_ROOT / 10);
    let dir = TempDir::new("adm-isolated");
    let mut pool = pool_in(&dir, |_| {});
    // One batch, so that the views share the copy of the ledger they are built on.
    let pays_b = world.transfer(&a, 2, b.address, 50 * ONE_ROOT);
    // What a has pending for b is not b's to spend until a block says so.
    let b_spends = world.transfer(&b, 2, a.address, 10 * ONE_ROOT);
    let next = world.transfer(&a, 3, b.address, ONE_ROOT);
    // a's view holds the two pending: 60 more is too much, 40 fits.
    let too_much = world.transfer(&a, 4, b.address, 60 * ONE_ROOT);
    let fits = world.transfer(&a, 4, b.address, 40 * ONE_ROOT);
    let batch: Vec<_> = [&pays_b, &b_spends, &next, &too_much, &fits]
        .into_iter()
        .map(entry)
        .collect();
    let result = pool
        .add_batch(&batch, &mut world.pool_ctx())
        .expect("a batch");
    assert_eq!(result.accepted, vec![pays_b.id(), next.id(), fits.id()]);
    let refused: Vec<_> = result
        .refused
        .iter()
        .map(|r| (r.index, r.refusal.reason))
        .collect();
    assert_eq!(
        refused,
        vec![(1, "insufficient_balance"), (3, "insufficient_balance")]
    );
    assert_eq!(world.nonce(a.address), 1);
    assert_eq!(world.nonce(b.address), 1);
}
