//! Room in a full pool: the victim is the transaction with the lowest fee per byte anywhere in the
//! pool, it leaves with the later transactions of its sender, and a newcomer enters only with a
//! fee per byte strictly above it.

mod common;

use common::*;
use heartwood_pool::PoolCode;
use heartwood_primitives::Amount;
use heartwood_transactions::handlers::transaction::fee_floor;

#[test]
fn a_high_fee_tail_does_not_shield_the_floor_fee_queue_before_it() {
    let mut world = World::new();
    let (a, b, c) = (Actor::new(), Actor::new(), Actor::new());
    for who in [&a, &b, &c] {
        world.activate(who, 100 * ONE_ROOT);
    }
    let sink = Actor::new().address;
    let floor = fee_floor(&world.apply_ctx(), &world.transfer(&a, 2, sink, 1)).expect("floor");
    let high = floor + 1_000;
    let dir = TempDir::new("evict-shield");
    let mut pool = pool_in(&dir, |options| {
        options.max_transactions_in_pool = 6;
        options.max_transactions_per_sender = 3;
    });
    let mut held = Vec::new();
    for who in [&a, &b] {
        for (nonce, fee) in [(2, floor), (3, floor), (4, high)] {
            let t = world.transfer_with_fee(who, nonce, sink, fee);
            post(&mut pool, &mut world, &t).expect("room");
            held.push(t);
        }
    }
    assert_eq!(pool.size(), 6);

    // Every tail pays `high`, and the newcomer pays less than that: the floor-fee transactions
    // are the victims all the same.
    let from_c = world.transfer_with_fee(&c, 2, sink, floor + 5);
    let result = pool
        .add_batch(&[entry(&from_c)], &mut world.pool_ctx())
        .expect("a batch");
    assert_eq!(result.accepted, vec![from_c.id()]);
    assert!(result.refused.is_empty());
    // Of the four floor-fee transactions the newest is the victim (b's second), and b's tail
    // goes with it, which cannot apply without it.
    assert_eq!(result.evicted.len(), 2);
    assert_eq!(result.evicted[0], held[4].id());
    assert_eq!(result.evicted[1], held[5].id());
    assert!(!pool.contains(&held[4].id()) && !pool.contains(&held[5].id()));
    for kept in [&held[0], &held[1], &held[2], &held[3]] {
        assert!(pool.contains(&kept.id()));
    }
    assert_eq!(pool.size(), 5);
}

#[test]
fn a_newcomer_must_pay_strictly_more_per_byte_than_the_victim() {
    let mut world = World::new();
    let (a, b, c) = (Actor::new(), Actor::new(), Actor::new());
    for who in [&a, &b, &c] {
        world.activate(who, 100 * ONE_ROOT);
    }
    let sink = Actor::new().address;
    let floor = fee_floor(&world.apply_ctx(), &world.transfer(&a, 2, sink, 1)).expect("floor");
    let dir = TempDir::new("evict-tie");
    let mut pool = pool_in(&dir, |options| options.max_transactions_in_pool = 2);
    let from_a = world.transfer_with_fee(&a, 2, sink, floor);
    let from_b = world.transfer_with_fee(&b, 2, sink, floor);
    post(&mut pool, &mut world, &from_a).expect("room");
    post(&mut pool, &mut world, &from_b).expect("room");

    // The same rate is a tie, and a tie keeps what is pooled.
    let level = world.transfer_with_fee(&c, 2, sink, floor);
    let refused = post(&mut pool, &mut world, &level).expect_err("full");
    assert_eq!(refused.refusal.code, PoolCode::PoolFull);
    assert_eq!(pool.size(), 2);
    assert!(pool.contains(&from_a.id()) && pool.contains(&from_b.id()));

    // A fee above it takes the place of the newest of the equals.
    let above = world.transfer_with_fee(&c, 2, sink, floor + 1);
    let result = pool
        .add_batch(&[entry(&above)], &mut world.pool_ctx())
        .expect("a batch");
    assert_eq!(result.accepted, vec![above.id()]);
    assert_eq!(result.evicted.len(), 1);
    assert_eq!(result.evicted[0], from_b.id());
    assert!(pool.contains(&from_a.id()));
}

#[test]
fn the_comparison_is_per_byte_not_the_absolute_fee() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    for who in [&a, &b] {
        world.activate(who, 100 * ONE_ROOT);
    }
    let sinks: Vec<_> = (0..20).map(|_| Actor::new().address).collect();
    let sink = sinks[0];
    let small_floor =
        fee_floor(&world.apply_ctx(), &world.transfer(&b, 2, sink, 1)).expect("floor");
    let wide = |world: &World, nonce: u64, fee: u128| {
        world.make(a.address, nonce, &[(0, &a.secret)], Some(fee), &|builder| {
            let to: Vec<_> = sinks.iter().map(|to| (*to, Amount::new(7))).collect();
            builder.transfer(&to).expect("a transfer")
        })
    };
    let probe = wide(&world, 2, 1);
    let wide_floor = fee_floor(&world.apply_ctx(), &probe).expect("floor");
    assert!(
        wide_floor > small_floor + 1,
        "a wide transfer has a higher floor"
    );

    let dir = TempDir::new("evict-rate");
    let mut pool = pool_in(&dir, |options| options.max_transactions_in_pool = 1);
    let big = wide(&world, 2, wide_floor);
    post(&mut pool, &mut world, &big).expect("room");
    // The newcomer pays less in all, but more per byte: it is the better offer.
    let small = world.transfer_with_fee(&b, 2, sink, wide_floor - 1);
    assert!(small.len() < big.len());
    let result = pool
        .add_batch(&[entry(&small)], &mut world.pool_ctx())
        .expect("a batch");
    assert_eq!(result.accepted, vec![small.id()]);
    assert_eq!(result.evicted.len(), 1);
    assert_eq!(result.evicted[0], big.id());
}
