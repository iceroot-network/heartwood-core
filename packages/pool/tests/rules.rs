//! The pool cases of N-STATE: rules of `operations.md` broken once, each refused by the pool with
//! the rule's own code, on the sender's view where an earlier transaction of the sender is
//! pending. Every transaction is made and signed with the builders; the refusals count against no
//! one (`attributable` false) and nothing refused is held.

mod common;

use common::*;
use heartwood_crypto::transactions::public_key_of;
use heartwood_crypto::transactions::types::{ResignKind, RotateTarget};
use heartwood_pool::{Pool, PoolCode};
use heartwood_primitives::{Amount, KeyRole};

/// Post `transaction` and expect the refusal `reason` with the code `Apply` and no score.
fn refused_with(
    pool: &mut Pool,
    world: &mut World,
    transaction: &heartwood_crypto::transactions::Transaction<
        heartwood_crypto::transactions::types::Operation,
    >,
    expected: &str,
) {
    let before = pool.size();
    let refused = post(pool, world, transaction).expect_err(expected);
    assert_eq!(refused.refusal.reason, expected, "{:?}", refused.refusal);
    assert_eq!(refused.refusal.code, PoolCode::Apply, "{expected}");
    assert!(!refused.refusal.attributable, "{expected}");
    assert_eq!(pool.size(), before, "{expected}: nothing is held");
}

#[test]
fn key_rules_in_the_pool() {
    let mut world = World::new();
    let (a, b, m) = (Actor::new(), Actor::new(), Actor::new());
    let (c, n) = (key(), key());
    let v = Actor::new();
    for who in [&a, &b, &m] {
        world.activate(who, 100 * ONE_ROOT);
    }
    world.register_validator(&v, "vera", &c, &n);
    let dir = TempDir::new("rules-keys");
    let mut pool = pool_in(&dir, |_| {});

    // A second key, then a second one again on the view that holds the first.
    let (s1, s2) = (key(), key());
    let first = world.tx(&a, 2, &|builder| {
        builder
            .second_key_register(builder.prove(KeyRole::Second, &s1).expect("proof"))
            .expect("second key")
    });
    post(&mut pool, &mut world, &first).expect("a second key");
    let again = world.make(
        a.address,
        3,
        &[(0, &a.secret), (1, &s1)],
        None,
        &|builder| {
            builder
                .second_key_register(builder.prove(KeyRole::Second, &s2).expect("proof"))
                .expect("second key")
        },
    );
    refused_with(&mut pool, &mut world, &again, "second_key_exists");

    // The next transaction of that account needs both keys on the view: with both it is admitted.
    let both = world.make(
        a.address,
        3,
        &[(0, &a.secret), (1, &s1)],
        None,
        &|builder| {
            builder
                .transfer(&[(b.address, Amount::new(ONE_ROOT))])
                .expect("a transfer")
        },
    );
    post(&mut pool, &mut world, &both).expect("signed by the account key and the second key");

    // Rotating a second key that the account has not.
    let rotate = world.tx(&b, 2, &|builder| {
        builder
            .key_rotate(
                RotateTarget::Second,
                builder.prove(KeyRole::Second, &s2).expect("proof"),
            )
            .expect("a rotation")
    });
    refused_with(&mut pool, &mut world, &rotate, "no_second_key");

    // A second key that another account holds as its account key, and one that is a validator's.
    let taken = world.tx(&b, 2, &|builder| {
        builder
            .second_key_register(builder.prove(KeyRole::Second, &a.secret).expect("proof"))
            .expect("second key")
    });
    refused_with(&mut pool, &mut world, &taken, "key_in_use");
    let validators = world.tx(&b, 2, &|builder| {
        builder
            .second_key_register(builder.prove(KeyRole::Second, &c).expect("proof"))
            .expect("second key")
    });
    refused_with(&mut pool, &mut world, &validators, "key_is_validator_key");

    // A multisig conversion, then a second key on the view of a multisig account.
    let (k1, k2) = (key(), key());
    let members = [public_key_of(&k1), public_key_of(&k2)];
    let convert = world.tx(&m, 2, &|builder| {
        builder.multisig_register(2, &members).expect("a multisig")
    });
    post(&mut pool, &mut world, &convert).expect("a multisig conversion");
    let after = world.make(m.address, 3, &[(0, &k1), (1, &k2)], None, &|builder| {
        builder
            .second_key_register(builder.prove(KeyRole::Second, &s2).expect("proof"))
            .expect("second key")
    });
    refused_with(&mut pool, &mut world, &after, "multisig_account");

    // The same multisig account's own transfer on that view is signed by its two members.
    let paid = world.make(m.address, 3, &[(0, &k1), (1, &k2)], None, &|builder| {
        builder
            .transfer(&[(b.address, Amount::new(ONE_ROOT))])
            .expect("a transfer")
    });
    post(&mut pool, &mut world, &paid).expect("a payment by the two members");
}

#[test]
fn name_validator_and_vote_rules_in_the_pool() {
    let mut world = World::new();
    let (a, b, w, v2) = (Actor::new(), Actor::new(), Actor::new(), Actor::new());
    let (c1, n1, c2, n2) = (key(), key(), key(), key());
    for who in [&a, &b, &w] {
        world.activate(who, 400 * ONE_ROOT);
    }
    world.register_validator(&v2, "vera", &c1, &n1);
    let v = Actor::new();
    world.register_validator(&v, "zebra", &c2, &n2);
    world.online.set(v.bytes(), 5, "0.1.0".to_owned());
    world.online.set(v2.bytes(), 5, "0.1.0".to_owned());
    let dir = TempDir::new("rules-names");
    let mut pool = pool_in(&dir, |_| {});

    // A name, then a second name for the same sender on the view that holds the first.
    let alice = world.tx(&a, 2, &|builder| {
        builder.name_register("alice").expect("a name")
    });
    post(&mut pool, &mut world, &alice).expect("a name");
    let second = world.tx(&a, 3, &|builder| {
        builder.name_register("alicia").expect("a name")
    });
    refused_with(&mut pool, &mut world, &second, "already_has_name");
    // A name that an account holds on the confirmed state.
    let held = world.tx(&b, 2, &|builder| {
        builder.name_register("zebra").expect("a name")
    });
    refused_with(&mut pool, &mut world, &held, "name_taken");

    // A registered validator registers again; another's consensus key is reserved.
    let (c3, n3) = (key(), key());
    let again = world.tx(&v, 2, &|builder| {
        builder
            .validator_register(
                Some("yak"),
                builder.prove(KeyRole::Consensus, &c3).expect("proof"),
                builder.prove(KeyRole::Node, &n3).expect("proof"),
            )
            .expect("registration")
    });
    refused_with(&mut pool, &mut world, &again, "already_validator");
    let reuse = world.tx(&w, 2, &|builder| {
        builder
            .validator_register(
                Some("wolf"),
                builder.prove(KeyRole::Consensus, &c1).expect("proof"),
                builder.prove(KeyRole::Node, &n3).expect("proof"),
            )
            .expect("registration")
    });
    refused_with(&mut pool, &mut world, &reuse, "key_in_use");

    // Votes: a validator account may not vote, a name must be a validator's; a vote is replaced
    // only by a different one, judged on the view that holds the first.
    let by_validator = world.tx(&v, 2, &|builder| {
        builder.vote(&[("vera", 10_000)]).expect("a vote")
    });
    refused_with(
        &mut pool,
        &mut world,
        &by_validator,
        "validator_cannot_vote",
    );
    let unknown = world.tx(&b, 2, &|builder| {
        builder.vote(&[("nobody", 10_000)]).expect("a vote")
    });
    refused_with(&mut pool, &mut world, &unknown, "unknown_validator");
    let withdraw = world.tx(&b, 2, &|builder| builder.vote(&[]).expect("a withdrawal"));
    refused_with(&mut pool, &mut world, &withdraw, "no_vote_to_withdraw");
    let vote = world.tx(&b, 2, &|builder| {
        builder.vote(&[("vera", 10_000)]).expect("a vote")
    });
    post(&mut pool, &mut world, &vote).expect("a vote");
    let same = world.tx(&b, 3, &|builder| {
        builder.vote(&[("vera", 10_000)]).expect("a vote")
    });
    refused_with(&mut pool, &mut world, &same, "vote_unchanged");
    let withdrawn = world.tx(&b, 3, &|builder| builder.vote(&[]).expect("a withdrawal"));
    post(&mut pool, &mut world, &withdrawn).expect("a withdrawal on the view that holds the vote");

    // Operations of a validator by a sender that is not one.
    let resign = world.tx(&w, 2, &|builder| {
        builder
            .validator_resign(ResignKind::Temporary)
            .expect("a resignation")
    });
    refused_with(&mut pool, &mut world, &resign, "not_validator");
    let share = world.tx(&w, 2, &|builder| {
        builder.share_declare(2_500, 7, w.address).expect("terms")
    });
    refused_with(&mut pool, &mut world, &share, "not_validator");

    // A consensus key waits one round; a second update while one is pending is refused.
    let (c4, c5) = (key(), key());
    let update = world.tx(&v2, 2, &|builder| {
        builder
            .validator_update(
                KeyRole::Consensus,
                builder.prove(KeyRole::Consensus, &c4).expect("proof"),
            )
            .expect("an update")
    });
    post(&mut pool, &mut world, &update).expect("a consensus key update");
    let pending = world.tx(&v2, 3, &|builder| {
        builder
            .validator_update(
                KeyRole::Consensus,
                builder.prove(KeyRole::Consensus, &c5).expect("proof"),
            )
            .expect("an update")
    });
    refused_with(&mut pool, &mut world, &pending, "update_pending");
    // The last validators cannot both leave: with two active and a seat count of one, one may.
    let resign_one = world.tx(&v2, 3, &|builder| {
        builder
            .validator_resign(ResignKind::Temporary)
            .expect("a resignation")
    });
    post(&mut pool, &mut world, &resign_one).expect("one of two validators may resign");
}

#[test]
fn the_sole_validator_cannot_resign() {
    let mut world = World::new();
    let v = Actor::new();
    world.register_validator(&v, "vera", &key(), &key());
    let dir = TempDir::new("rules-sole");
    let mut pool = pool_in(&dir, |_| {});
    let resign = world.tx(&v, 2, &|builder| {
        builder
            .validator_resign(ResignKind::Temporary)
            .expect("a resignation")
    });
    refused_with(&mut pool, &mut world, &resign, "too_few_validators");
}
