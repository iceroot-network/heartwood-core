//! The pause of the stall rule in the pool (`docs/finality.md` section 13): while the block after
//! the tip would be paused, admission refuses a kind that is not on the pause list with the code
//! `paused`, before the fee floor and before any signature, and the refusal counts against no one;
//! a kind of the list goes on to its own rules. A transaction admitted before the pause waits: no
//! clean-up, re-add or restore drops it for the pause, and a collation leaves it out of the block
//! and keeps it, until a collation without the pause offers it. Every transaction is made with the
//! builders and real signatures.

mod common;

use common::*;
use heartwood_crypto::transactions::types::ResignKind;
use heartwood_pool::{Entry, PoolCode};
use heartwood_state::finality::stall::Pause;

#[test]
fn in_a_pause_a_kind_off_the_list_is_refused_before_the_fee_floor() {
    let mut world = World::new();
    let (a, b, v, w) = (Actor::new(), Actor::new(), Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    world.register_validator(&v, "vera", &key(), &key());
    world.register_validator(&w, "wolf", &key(), &key());
    world.online.set(v.bytes(), 9, "0.1.0".to_owned());
    let dir = TempDir::new("pause-admission");
    let mut pool = pool_in(&dir, |_| {});
    world.pause = Pause::Paused;

    let transfer = world.transfer(&a, 2, b.address, ONE_ROOT);
    let refused = post(&mut pool, &mut world, &transfer).expect_err("paused");
    assert_eq!(refused.refusal.code, PoolCode::Apply);
    assert_eq!(refused.refusal.reason, "paused");
    assert!(!refused.refusal.attributable);
    assert_eq!(refused.id, Some(transfer.id()));
    // A fee of 0, under the floor: the pause answers first.
    let free = world.make(a.address, 2, &[(0, &a.secret)], Some(0), &|builder| {
        builder
            .transfer(&[(b.address, heartwood_primitives::Amount::new(7))])
            .expect("a transfer")
    });
    assert_eq!(reason(&post(&mut pool, &mut world, &free)), Some("paused"));
    // A resignation is of the list: it reaches its own rules, refused for a sender that is no
    // validator and admitted for one that is.
    let resign = |actor: &Actor| {
        world.make(
            actor.address,
            2,
            &[(0, &actor.secret)],
            Some(0),
            &|builder| {
                builder
                    .validator_resign(ResignKind::Temporary)
                    .expect("a resignation")
            },
        )
    };
    let (not_validator, validator) = (resign(&a), resign(&v));
    assert_eq!(
        reason(&post(&mut pool, &mut world, &not_validator)),
        Some("not_validator")
    );
    post(&mut pool, &mut world, &validator).expect("a validator resigns in a pause");
    assert_eq!(pool.size(), 1);
    // Without the pause the transfer is admitted.
    world.pause = Pause::Free;
    post(&mut pool, &mut world, &transfer).expect("admitted");
    assert_eq!(pool.size(), 2);
}

#[test]
fn a_transaction_admitted_before_a_pause_waits_and_is_offered_after_it() {
    let mut world = World::new();
    let (a, b, c) = (Actor::new(), Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    world.activate(&c, 100 * ONE_ROOT);
    let dir = TempDir::new("pause-waits");
    let mut pool = pool_in(&dir, |_| {});
    let waiting = world.transfer(&a, 2, b.address, ONE_ROOT);
    post(&mut pool, &mut world, &waiting).expect("admitted before the pause");

    world.pause = Pause::Paused;
    let cleaned = pool.clean_up(&mut world.pool_ctx()).expect("a clean-up");
    assert!(cleaned.removed.is_empty());
    let swept = pool
        .remove_forged(&[], &mut world.pool_ctx())
        .expect("a sweep");
    assert!(swept.removed.is_empty());
    let collated = pool
        .collate(&mut world.pool_ctx(), &[])
        .expect("a collation");
    assert!(collated.candidates.is_empty() && collated.removed.is_empty());
    assert!(pool.contains(&waiting.id()));
    // A reverted block's transfer is put back during the pause, and the stored ones are restored.
    let reverted = world.transfer(&c, 2, b.address, ONE_ROOT);
    let entries = [Entry {
        bytes: reverted.bytes().to_vec(),
    }];
    let readded = pool
        .readd(&entries, &mut world.pool_ctx())
        .expect("a re-add");
    assert_eq!(readded.added, vec![reverted.id()]);
    pool.restore(&mut world.pool_ctx()).expect("a restore");
    assert!(pool.contains(&waiting.id()) && pool.contains(&reverted.id()));
    let collated = pool
        .collate(&mut world.pool_ctx(), &[])
        .expect("a collation");
    assert!(collated.candidates.is_empty());
    assert_eq!(pool.size(), 2);

    // The first collation without the pause offers both.
    world.pause = Pause::Free;
    let collated = pool
        .collate(&mut world.pool_ctx(), &[])
        .expect("a collation");
    let mut offered = collated.candidates;
    offered.sort();
    let mut expected = vec![waiting.bytes().to_vec(), reverted.bytes().to_vec()];
    expected.sort();
    assert_eq!(offered, expected);
}
