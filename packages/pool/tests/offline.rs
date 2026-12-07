//! `ERR_OFFLINE` (attestation v2, S-ID-L13): a vote for a validator that has not resigned, and a
//! revoke by a validator, enter the pool only while the node-local record shows the validator
//! online; the record is fed by attestations and expires after five rounds.

mod common;

use common::*;
use heartwood_crypto::transactions::types::ResignKind;
use heartwood_pool::PoolCode;

#[test]
fn a_vote_for_an_unattested_validator_is_refused_and_then_admitted() {
    let mut world = World::new();
    let (v, w, b) = (Actor::new(), Actor::new(), Actor::new());
    world.register_validator(&v, "vera", &key(), &key());
    world.register_validator(&w, "wolf", &key(), &key());
    world.activate(&b, 100 * ONE_ROOT);
    let dir = TempDir::new("offline-vote");
    let mut pool = pool_in(&dir, |_| {});

    let vote = world.tx(&b, 2, &|builder| {
        builder.vote(&[("vera", 10_000)]).expect("a vote")
    });
    let refused = post(&mut pool, &mut world, &vote).expect_err("vera is not shown online");
    assert_eq!(refused.refusal.code, PoolCode::Offline);
    assert_eq!(refused.refusal.reason, "validator_offline");
    assert!(!refused.refusal.attributable);
    assert_eq!(pool.size(), 0);

    // An attestation of round 7 arrives: the same vote, unchanged, is admitted.
    world.online.set(v.bytes(), 7, "0.1.0".to_owned());
    post(&mut pool, &mut world, &vote).expect("vera is online");

    // The record is by validator: a vote that names a second validator is refused for that one.
    let two = world.tx(&b, 3, &|builder| {
        builder
            .vote(&[("vera", 5_000), ("wolf", 5_000)])
            .expect("a vote")
    });
    assert_eq!(
        reason(&post(&mut pool, &mut world, &two)),
        Some("validator_offline")
    );
    world.online.set(w.bytes(), 7, "0.1.0".to_owned());
    post(&mut pool, &mut world, &two).expect("both are online");

    // The entries expire five rounds on: round 7 still counts at round 12, not at round 13.
    let dir = TempDir::new("offline-expiry");
    let mut pool = pool_in(&dir, |_| {});
    let vote = world.tx(&b, 2, &|builder| {
        builder.vote(&[("vera", 10_000)]).expect("a vote")
    });
    world.online.expire(12);
    let id = post(&mut pool, &mut world, &vote).expect("round 7 plus five is round 12");
    pool.flush().expect("flush");
    assert!(!pool.contains(&id));
    world.online.expire(13);
    assert_eq!(
        reason(&post(&mut pool, &mut world, &vote)),
        Some("validator_offline")
    );
}

#[test]
fn a_resigned_validator_needs_no_attestation_to_be_voted_for_and_a_revoke_does() {
    let mut world = World::new();
    let (v, w, b) = (Actor::new(), Actor::new(), Actor::new());
    world.register_validator(&v, "vera", &key(), &key());
    world.register_validator(&w, "wolf", &key(), &key());
    world.activate(&b, 100 * ONE_ROOT);
    let resign = world.make(v.address, 2, &[(0, &v.secret)], Some(0), &|builder| {
        builder
            .validator_resign(ResignKind::Temporary)
            .expect("a resignation")
    });
    world.confirm(&resign).expect("a temporary resignation");
    let dir = TempDir::new("offline-resigned");
    let mut pool = pool_in(&dir, |_| {});

    // Nothing is attested, and the validator has resigned: a vote for it is not the offline rule's.
    let vote = world.tx(&b, 2, &|builder| {
        builder.vote(&[("vera", 10_000)]).expect("a vote")
    });
    post(&mut pool, &mut world, &vote).expect("a resigned validator is not asked to be online");

    // A revoke after the delay is the validator's own transaction and needs its node online.
    world.advance(6);
    let revoke = world.make(v.address, 3, &[(0, &v.secret)], Some(0), &|builder| {
        builder
            .validator_resign(ResignKind::Revoke)
            .expect("a revocation")
    });
    let refused =
        post(&mut pool, &mut world, &revoke).expect_err("vera's node is not shown online");
    assert_eq!(refused.refusal.code, PoolCode::Offline);
    assert!(!refused.refusal.attributable);
    world.online.set(v.bytes(), 9, "0.1.0".to_owned());
    post(&mut pool, &mut world, &revoke).expect("vera is online");
}
