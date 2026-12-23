//! The checks the pool runs to refuse an entry are bounded (`docs/spec/operations.md` section 3):
//! the witnesses of transactions whose nonce is not their sender's next, at each tip and for each
//! peer. A transaction at the next nonce is never metered, and over the bound a transaction is
//! refused on its nonce without a signature verified.

mod common;

use std::net::IpAddr;

use common::*;
use heartwood_crypto::transactions::Transaction;
use heartwood_crypto::transactions::types::{Operation, RotateTarget};
use heartwood_pool::{
    OFF_NONCE_CHECK_BUDGET, OFF_NONCE_CHECK_BUDGET_PER_PEER, Source, UNCHECKED_VIEW_BUDGET_PER_PEER,
};
use heartwood_primitives::{Amount, KeyRole};

/// A sender with a record whose confirmed nonce is 2: its next nonce is 3.
fn recorded(world: &mut World) -> (Actor, Actor) {
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let second = world.transfer(&a, 2, b.address, ONE_ROOT);
    world.confirm(&second).expect("a block");
    (a, b)
}

/// A transaction naming `sender` at `nonce` under a key that is not the sender's; `n` apart from
/// the others.
fn under_another_key(world: &World, sender: &Actor, nonce: u64, n: u128) -> Transaction<Operation> {
    let other = Actor::new();
    world.make(
        sender.address,
        nonce,
        &[(0, &other.secret)],
        None,
        &|builder| {
            builder
                .transfer(&[(sender.address, Amount::new(7 + n))])
                .expect("a transfer")
        },
    )
}

fn peer(last: u8) -> Source {
    Source::Peer(IpAddr::from([192, 0, 2, last]))
}

fn answer(
    pool: &mut heartwood_pool::Pool,
    world: &mut World,
    source: Source,
    transaction: &Transaction<Operation>,
) -> (&'static str, bool) {
    let refused = post_from(pool, world, source, transaction).expect_err("refused");
    (refused.refusal.reason, refused.refusal.attributable)
}

#[test]
fn the_witnesses_of_used_nonces_are_verified_up_to_a_bound_at_each_tip() {
    let mut world = World::new();
    let (a, b) = recorded(&mut world);
    let dir = TempDir::new("budgets-stale");
    let mut pool = pool_in(&dir, |_| {});
    for n in 0..OFF_NONCE_CHECK_BUDGET as u128 + 8 {
        let stale = under_another_key(&world, &a, 2, n);
        let (reason, attributable) = answer(&mut pool, &mut world, Source::Local, &stale);
        let expected = if (n as usize) < OFF_NONCE_CHECK_BUDGET {
            "bad_signature"
        } else {
            "bad_nonce"
        };
        assert_eq!(reason, expected, "refusal {n}");
        assert!(!attributable);
    }
    assert_eq!(pool.witness_checks(), OFF_NONCE_CHECK_BUDGET as u64);
    assert_eq!(pool.views_built(), 0, "no view was built");
    // The sender's own next transaction is not metered.
    let next = world.transfer(&a, 3, b.address, ONE_ROOT);
    post(&mut pool, &mut world, &next).expect("the sender's next transaction");
    let verified = pool.witness_checks();
    assert_eq!(verified, OFF_NONCE_CHECK_BUDGET as u64 + 1);
    // A new tip starts the count again.
    world.advance(1);
    let stale = under_another_key(&world, &a, 2, 1_000);
    let (reason, _) = answer(&mut pool, &mut world, Source::Local, &stale);
    assert_eq!(reason, "bad_signature");
    assert_eq!(pool.witness_checks(), verified + 1);
}

#[test]
fn a_nonce_that_is_not_the_next_is_refused_on_its_nonce_with_or_without_the_check() {
    let mut world = World::new();
    let (a, b) = recorded(&mut world);
    let dir = TempDir::new("budgets-gaps");
    let mut pool = pool_in(&dir, |_| {});
    let queued = world.transfer(&a, 3, b.address, ONE_ROOT);
    post(&mut pool, &mut world, &queued).expect("a queued transaction");
    // The witness of a gap or a pooled nonce is checked while the bound lasts.
    let gap = under_another_key(&world, &a, 9, 0);
    let pooled = under_another_key(&world, &a, 3, 0);
    for transaction in [&gap, &pooled] {
        let (reason, attributable) = answer(&mut pool, &mut world, Source::Local, transaction);
        assert_eq!(reason, "bad_signature");
        assert!(!attributable);
    }
    for n in 0..OFF_NONCE_CHECK_BUDGET as u128 {
        let stale = under_another_key(&world, &a, 2, n);
        answer(&mut pool, &mut world, Source::Local, &stale);
    }
    // Then the same are refused on their nonce, a good witness among them.
    let genuine_gap = world.transfer(&a, 9, b.address, ONE_ROOT);
    let genuine_pooled = world.transfer(&a, 3, b.address, 2 * ONE_ROOT);
    for transaction in [&gap, &pooled, &genuine_gap, &genuine_pooled] {
        let (reason, attributable) = answer(&mut pool, &mut world, Source::Local, transaction);
        assert_eq!(reason, "bad_nonce");
        assert!(!attributable);
    }
}

#[test]
fn a_wrong_witness_at_the_next_nonce_is_never_metered() {
    let mut world = World::new();
    let (a, b) = recorded(&mut world);
    let dir = TempDir::new("budgets-next");
    let mut pool = pool_in(&dir, |_| {});
    for n in 0..OFF_NONCE_CHECK_BUDGET as u128 + 20 {
        let junk = under_another_key(&world, &a, 3, n);
        let (reason, attributable) = answer(&mut pool, &mut world, Source::Local, &junk);
        assert_eq!(reason, "bad_signature", "refusal {n}");
        assert!(attributable);
    }
    assert_eq!(pool.witness_checks(), OFF_NONCE_CHECK_BUDGET as u64 + 20);
    let genuine = world.transfer(&a, 3, b.address, ONE_ROOT);
    post(&mut pool, &mut world, &genuine).expect("the sender's next transaction");
}

#[test]
fn a_peer_cannot_spend_the_checks_of_another() {
    let mut world = World::new();
    let (a, _) = recorded(&mut world);
    let dir = TempDir::new("budgets-peers");
    let mut pool = pool_in(&dir, |_| {});
    let mut n = 0u128;
    let mut stale = |world: &World| {
        n += 1;
        under_another_key(world, &a, 2, n)
    };
    for _ in 0..OFF_NONCE_CHECK_BUDGET_PER_PEER {
        let tx = stale(&world);
        assert_eq!(
            answer(&mut pool, &mut world, peer(1), &tx).0,
            "bad_signature"
        );
    }
    let tx = stale(&world);
    assert_eq!(answer(&mut pool, &mut world, peer(1), &tx).0, "bad_nonce");
    // The others have their own, until the tip's bound for all is spent.
    for last in 2..=4 {
        for _ in 0..OFF_NONCE_CHECK_BUDGET_PER_PEER {
            let tx = stale(&world);
            assert_eq!(
                answer(&mut pool, &mut world, peer(last), &tx).0,
                "bad_signature"
            );
        }
    }
    assert_eq!(pool.witness_checks(), OFF_NONCE_CHECK_BUDGET as u64);
    for source in [peer(5), Source::Local] {
        let tx = stale(&world);
        assert_eq!(answer(&mut pool, &mut world, source, &tx).0, "bad_nonce");
    }
    assert_eq!(pool.witness_checks(), OFF_NONCE_CHECK_BUDGET as u64);
}

/// Post transactions naming a sender whose witness the pool cannot verify before its view: the
/// first `UNCHECKED_VIEW_BUDGET_PER_PEER` of a peer build the view, the rest are answered
/// `view_unavailable` without one; another peer and this node's own posts are judged as ever.
fn views_are_bounded_for_each_peer(
    pool: &mut heartwood_pool::Pool,
    world: &mut World,
    sender: &Actor,
    nonce: u64,
) {
    let mut n = 0u128;
    let mut junk = |world: &World| {
        n += 1;
        under_another_key(world, sender, nonce, n)
    };
    let built = pool.views_built();
    for k in 0..UNCHECKED_VIEW_BUDGET_PER_PEER {
        let tx = junk(world);
        let (reason, _) = answer(pool, world, peer(1), &tx);
        assert_ne!(reason, "view_unavailable", "refusal {k}");
    }
    let spent = pool.views_built();
    assert_eq!(spent, built + UNCHECKED_VIEW_BUDGET_PER_PEER as u64);
    for _ in 0..8 {
        let tx = junk(world);
        let (reason, attributable) = answer(pool, world, peer(1), &tx);
        assert_eq!(reason, "view_unavailable");
        assert!(!attributable);
    }
    assert_eq!(pool.views_built(), spent, "no view was built");
    for source in [peer(2), Source::Local] {
        let tx = junk(world);
        let (reason, _) = answer(pool, world, source, &tx);
        assert_ne!(reason, "view_unavailable");
    }
    assert_eq!(pool.views_built(), spent + 2);
    // A new tip starts the count again.
    world.advance(1);
    let tx = junk(world);
    let (reason, _) = answer(pool, world, peer(1), &tx);
    assert_ne!(reason, "view_unavailable");
}

#[test]
fn a_peer_has_a_bound_on_the_views_built_for_a_sender_without_a_record() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.fund(a.address, 100 * ONE_ROOT);
    let dir = TempDir::new("budgets-views-keyless");
    let mut pool = pool_in(&dir, |_| {});
    let first = world.transfer(&a, 1, b.address, ONE_ROOT);
    post_from(&mut pool, &mut world, peer(3), &first).expect("a first transaction");
    views_are_bounded_for_each_peer(&mut pool, &mut world, &a, 3);
    // The sender's own next transaction is admitted from a peer that has its share.
    let next = world.transfer(&a, 2, b.address, ONE_ROOT);
    post_from(&mut pool, &mut world, peer(2), &next).expect("the sender's next transaction");
}

#[test]
fn a_peer_has_a_bound_on_the_views_built_for_a_sender_with_a_key_change_pending() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("budgets-views-rotation");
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
    post_from(&mut pool, &mut world, peer(3), &rotation).expect("a rotation");
    views_are_bounded_for_each_peer(&mut pool, &mut world, &a, 3);
    let genuine = world.make(a.address, 3, &[(0, &fresh)], None, &|builder| {
        builder
            .transfer(&[(b.address, Amount::new(ONE_ROOT))])
            .expect("a transfer")
    });
    post_from(&mut pool, &mut world, peer(2), &genuine).expect("the sender's next transaction");
}

#[test]
fn a_sender_with_nothing_held_costs_no_view_and_no_share() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.fund(a.address, 100 * ONE_ROOT);
    let dir = TempDir::new("budgets-views-empty");
    let mut pool = pool_in(&dir, |_| {});
    for n in 0..UNCHECKED_VIEW_BUDGET_PER_PEER as u128 + 8 {
        let junk = under_another_key(&world, &a, 2, n);
        let (reason, _) = answer(&mut pool, &mut world, peer(1), &junk);
        assert_eq!(reason, "bad_nonce", "refusal {n}");
    }
    assert_eq!(pool.views_built(), 0);
    let first = world.transfer(&a, 1, b.address, ONE_ROOT);
    post_from(&mut pool, &mut world, peer(1), &first).expect("the sender's first transaction");
}
