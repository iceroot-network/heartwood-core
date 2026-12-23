//! The witness is checked before the sender's view is built, and a sender's refusals that no one
//! can be blamed for are limited at each tip (`docs/spec/operations.md` section 3): the work a
//! refused entry costs is bounded, whatever the entry's bytes.

mod common;

use common::*;
use heartwood_crypto::transactions::types::RotateTarget;
use heartwood_pool::{PoolCode, REFUSAL_BUDGET};
use heartwood_primitives::{Address, Amount, KeyRole};
use heartwood_transactions::handlers::transaction::fee_floor;

/// A transfer of `a` at `nonce` whose amount the account cannot cover, `n` apart from the others.
fn unaffordable(
    world: &World,
    a: &Actor,
    nonce: u64,
    n: u128,
) -> heartwood_crypto::transactions::Transaction<heartwood_crypto::transactions::types::Operation> {
    world.transfer(a, nonce, Actor::new().address, 1_000 * ONE_ROOT + n)
}

#[test]
fn a_wrong_witness_is_refused_as_such_before_the_senders_view_is_built() {
    let mut world = World::new();
    let (a, b, stranger) = (Actor::new(), Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("adm-order-witness");
    let mut pool = pool_in(&dir, |_| {});
    let queued = world.transfer(&a, 2, b.address, ONE_ROOT);
    post(&mut pool, &mut world, &queued).expect("a queued transfer");
    let built = pool.views_built();
    // The next nonce, a key the account does not hold, and more than the account holds: the
    // witness is the cheapest decisive check, so it names the refusal, attributably.
    let junk = world.make(a.address, 3, &[(0, &stranger.secret)], None, &|builder| {
        builder
            .transfer(&[(b.address, Amount::new(1_000 * ONE_ROOT))])
            .expect("a transfer")
    });
    let refused = post(&mut pool, &mut world, &junk).expect_err("a wrong witness");
    assert_eq!(refused.refusal.code, PoolCode::BadWitness);
    assert_eq!(refused.refusal.reason, "bad_signature");
    assert!(refused.refusal.attributable);
    assert_eq!(pool.views_built(), built, "no view was built for it");
}

#[test]
fn a_sender_has_a_budget_of_unattributable_refusals_at_each_tip() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("adm-order-budget");
    let mut pool = pool_in(&dir, |_| {});
    let queued = world.transfer(&a, 2, b.address, ONE_ROOT);
    post(&mut pool, &mut world, &queued).expect("a queued transfer");
    let built = pool.views_built();
    for n in 0..REFUSAL_BUDGET as u128 {
        let junk = unaffordable(&world, &a, 3, n);
        let refused = post(&mut pool, &mut world, &junk).expect_err("more than the balance");
        assert_eq!(
            refused.refusal.reason, "insufficient_balance",
            "refusal {n}"
        );
        assert!(!refused.refusal.attributable);
    }
    assert_eq!(pool.views_built(), built + REFUSAL_BUDGET as u64);
    // Beyond the budget the pool answers Retry without building the view, for a variant of the
    // same bytes as for a transfer that would have been admitted.
    let variant = unaffordable(&world, &a, 3, 99);
    let affordable = world.transfer(&a, 3, b.address, ONE_ROOT);
    for transaction in [&variant, &affordable] {
        let refused = post(&mut pool, &mut world, transaction).expect_err("over the budget");
        assert_eq!(refused.refusal.code, PoolCode::Retry);
        assert_eq!(refused.refusal.reason, "view_unavailable");
    }
    assert_eq!(pool.views_built(), built + REFUSAL_BUDGET as u64);
    // A new tip starts the count again.
    world.advance(1);
    let junk = unaffordable(&world, &a, 3, 100);
    let refused = post(&mut pool, &mut world, &junk).expect_err("more than the balance");
    assert_eq!(refused.refusal.reason, "insufficient_balance");
}

#[test]
fn a_wrong_witness_on_a_nonce_that_is_not_the_next_counts_against_no_one() {
    let mut world = World::new();
    let (a, b, stranger) = (Actor::new(), Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("adm-order-stale");
    let mut pool = pool_in(&dir, |_| {});
    // A transaction of an older nonce may have been valid under keys that have since changed:
    // refused for its witness, but not held against whoever relayed it.
    let stale = world.make(a.address, 5, &[(0, &stranger.secret)], None, &|builder| {
        builder
            .transfer(&[(b.address, Amount::new(7))])
            .expect("a transfer")
    });
    let refused = post(&mut pool, &mut world, &stale).expect_err("a wrong witness");
    assert_eq!(refused.refusal.code, PoolCode::BadWitness);
    assert!(!refused.refusal.attributable);
}

/// A sender with `count` more confirmed transfers after its first one, each returned.
fn confirmed_history(
    world: &mut World,
    a: &Actor,
    count: u64,
) -> Vec<
    heartwood_crypto::transactions::Transaction<heartwood_crypto::transactions::types::Operation>,
> {
    let sink = Actor::new().address;
    let mut history = Vec::new();
    for nonce in 2..2 + count {
        let sent = world.transfer(a, nonce, sink, 1);
        world.confirm(&sent).expect("a confirmed transfer");
        history.push(sent);
    }
    history
}

fn batch(
    transactions: &[&heartwood_crypto::transactions::Transaction<
        heartwood_crypto::transactions::types::Operation,
    >],
) -> Vec<heartwood_pool::Entry> {
    transactions.iter().map(|t| entry(t)).collect()
}

#[test]
fn replays_of_confirmed_transactions_do_not_lock_the_sender_out() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let history = confirmed_history(&mut world, &a, REFUSAL_BUDGET as u64 + 2);
    let dir = TempDir::new("adm-order-replay");
    let mut pool = pool_in(&dir, |_| {});
    // The batch of the peer route: more replays than the budget, in one request.
    let replays: Vec<_> = history.iter().collect();
    assert!(replays.len() > REFUSAL_BUDGET);
    let result = pool
        .add_batch(&batch(&replays), &mut world.pool_ctx())
        .expect("a batch");
    assert!(result.accepted.is_empty());
    assert_eq!(result.refused.len(), replays.len());
    // The sender's own next transaction is judged, not answered Retry.
    let next = world.transfer(&a, world.nonce(a.address) + 1, b.address, ONE_ROOT);
    let admitted = post(&mut pool, &mut world, &next);
    assert!(
        admitted.is_ok(),
        "the honest transaction is admitted, got {:?}",
        reason(&admitted)
    );
}

#[test]
fn a_replayed_confirmed_transaction_is_bad_nonce_and_is_not_counted() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let history = confirmed_history(&mut world, &a, 2);
    let dir = TempDir::new("adm-order-replay-one");
    let mut pool = pool_in(&dir, |_| {});
    // A pending transaction, so that a view would be built for any judgement on its sender.
    let queued = world.transfer(&a, world.nonce(a.address) + 1, b.address, ONE_ROOT);
    post(&mut pool, &mut world, &queued).expect("a queued transfer");
    let built = pool.views_built();
    for _ in 0..=REFUSAL_BUDGET {
        for replay in &history {
            let refused = post(&mut pool, &mut world, replay).expect_err("an used nonce");
            assert_eq!(refused.refusal.code, PoolCode::Apply);
            assert_eq!(refused.refusal.reason, "bad_nonce");
            assert!(!refused.refusal.attributable);
        }
    }
    assert_eq!(pool.views_built(), built, "no view was built for a replay");
    // The budget is whole: REFUSAL_BUDGET other refusals are still judged, the next is not.
    for n in 0..REFUSAL_BUDGET as u128 {
        let junk = unaffordable(&world, &a, world.nonce(a.address) + 2, n);
        let refused = post(&mut pool, &mut world, &junk).expect_err("more than the balance");
        assert_eq!(
            refused.refusal.reason, "insufficient_balance",
            "refusal {n}"
        );
    }
    let junk = unaffordable(&world, &a, world.nonce(a.address) + 2, 99);
    let refused = post(&mut pool, &mut world, &junk).expect_err("over the budget");
    assert_eq!(refused.refusal.reason, "view_unavailable");
}

#[test]
fn a_used_nonce_that_also_breaks_an_operation_rule_keeps_the_operation_answer() {
    let mut world = World::new();
    let a = Actor::new();
    world.activate(&a, 100 * ONE_ROOT);
    confirmed_history(&mut world, &a, 1);
    let dir = TempDir::new("adm-order-replay-stage3");
    let mut pool = pool_in(&dir, |_| {});
    // A vote for a validator that does not exist is `unknown_validator` whatever its nonce: stage
    // 3 is judged before the nonce of stage 4, and a used nonce does not change that answer.
    let vote = world.make(a.address, 2, &[(0, &a.secret)], None, &|builder| {
        builder.vote(&[("nobody", 10_000)]).expect("a vote")
    });
    let refused = post(&mut pool, &mut world, &vote).expect_err("an unknown validator");
    assert_eq!(refused.refusal.reason, "unknown_validator");
    assert!(!refused.refusal.attributable);
}

/// A transfer naming `sender` at `nonce`, signed by a key that is not the sender's, that the
/// sender's balance cannot cover; `n` apart from the others.
fn under_another_key(
    world: &World,
    sender: &Actor,
    nonce: u64,
    n: u128,
) -> heartwood_crypto::transactions::Transaction<heartwood_crypto::transactions::types::Operation> {
    let other = Actor::new();
    world.make(
        sender.address,
        nonce,
        &[(0, &other.secret)],
        None,
        &|builder| {
            builder
                .transfer(&[(
                    Address::from_bytes([0xdd; 32]),
                    Amount::new(1_000 * ONE_ROOT + n),
                )])
                .expect("a transfer")
        },
    )
}

#[test]
fn refusals_of_a_witness_not_checked_first_are_not_counted_against_the_named_sender() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    // A funded account that has sent nothing: no authentication record yet.
    world.fund(a.address, 100 * ONE_ROOT);
    let dir = TempDir::new("adm-order-unchecked");
    let mut pool = pool_in(&dir, |_| {});
    for n in 0..REFUSAL_BUDGET as u128 + 2 {
        let junk = under_another_key(&world, &a, 2, n);
        let refused = post(&mut pool, &mut world, &junk).expect_err("not the next nonce");
        assert_eq!(refused.refusal.reason, "bad_nonce", "refusal {n}");
        assert!(!refused.refusal.attributable);
    }
    // The sender's own first transaction is judged as ever.
    let first = world.transfer(&a, 1, b.address, ONE_ROOT);
    post(&mut pool, &mut world, &first).expect("the sender's first transaction");
}

#[test]
fn refusals_while_a_key_change_is_pending_are_not_counted_against_the_named_sender() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("adm-order-key-change");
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
    // The witness cannot be judged before the view while the keys are moving: the refusals of
    // other keys' transactions at the next nonce are the view's, and none is counted.
    for n in 0..REFUSAL_BUDGET as u128 + 2 {
        let junk = under_another_key(&world, &a, 3, n);
        let refused = post(&mut pool, &mut world, &junk).expect_err("more than the balance");
        assert!(!refused.refusal.attributable);
        assert_ne!(refused.refusal.code, PoolCode::Retry, "refusal {n}");
    }
    let genuine = world.make(a.address, 3, &[(0, &fresh)], None, &|builder| {
        builder
            .transfer(&[(b.address, Amount::new(ONE_ROOT))])
            .expect("a transfer")
    });
    post(&mut pool, &mut world, &genuine).expect("the sender's next transaction");
}

#[test]
fn a_wrong_witness_at_the_next_nonce_stays_attributable_and_costs_the_sender_nothing() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("adm-order-wrong-witness");
    let mut pool = pool_in(&dir, |_| {});
    for n in 0..REFUSAL_BUDGET as u128 + 2 {
        let junk = under_another_key(&world, &a, 2, n);
        let refused = post(&mut pool, &mut world, &junk).expect_err("a wrong witness");
        assert_eq!(refused.refusal.code, PoolCode::BadWitness, "refusal {n}");
        assert!(refused.refusal.attributable);
    }
    let genuine = world.transfer(&a, 2, b.address, ONE_ROOT);
    post(&mut pool, &mut world, &genuine).expect("the sender's next transaction");
}

#[test]
fn a_next_nonce_beyond_the_senders_share_is_answered_without_a_view() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("adm-order-share");
    let mut pool = pool_in(&dir, |options| options.max_transactions_per_sender = 2);
    for nonce in [2, 3] {
        let queued = world.transfer(&a, nonce, b.address, ONE_ROOT);
        post(&mut pool, &mut world, &queued).expect("room");
    }
    let built = pool.views_built();
    // The room does not depend on the view: the sender's next nonce, valid or not and sent again
    // and again, is answered on the share alone, builds no view and spends none of the budget.
    for n in 0..REFUSAL_BUDGET as u128 + 2 {
        let valid = world.transfer(&a, 4, b.address, ONE_ROOT + n);
        for transaction in [&valid, &valid, &unaffordable(&world, &a, 4, n)] {
            let refused = post(&mut pool, &mut world, transaction).expect_err("no room");
            assert_eq!(
                refused.refusal.code,
                PoolCode::ExceedsMaxCount,
                "refusal {n}"
            );
            assert_eq!(refused.refusal.reason, "sender_pool_limit");
            assert!(!refused.refusal.attributable);
        }
    }
    assert_eq!(pool.views_built(), built, "no view was built");
    // A nonce that is not the next is judged on its view as before.
    let pooled = world.transfer(&a, 3, b.address, 2 * ONE_ROOT);
    let refused = post(&mut pool, &mut world, &pooled).expect_err("a pooled nonce");
    assert_eq!(refused.refusal.reason, "bad_nonce");
}

#[test]
fn a_next_nonce_that_finds_the_pool_full_is_answered_without_a_view() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    world.activate(&b, 100 * ONE_ROOT);
    let sink = Actor::new().address;
    let floor = fee_floor(&world.apply_ctx(), &world.transfer(&a, 2, sink, 1)).expect("floor");
    let dir = TempDir::new("adm-order-full");
    let mut pool = pool_in(&dir, |options| options.max_transactions_in_pool = 2);
    let from_b = world.transfer_with_fee(&b, 2, sink, floor + 10);
    for queued in [&world.transfer_with_fee(&a, 2, sink, floor + 10), &from_b] {
        post(&mut pool, &mut world, queued).expect("room");
    }
    let built = pool.views_built();
    let low = world.transfer_with_fee(&a, 3, sink, floor);
    for n in 0..REFUSAL_BUDGET + 2 {
        let refused = post(&mut pool, &mut world, &low).expect_err("the pool is full");
        assert_eq!(refused.refusal.code, PoolCode::PoolFull, "refusal {n}");
    }
    assert_eq!(pool.views_built(), built, "no view was built");
    // A higher fee still enters, in place of the other sender's transaction, judged on its view.
    let high = world.transfer_with_fee(&a, 3, sink, floor + 20);
    let result = pool
        .add_batch(&[entry(&high)], &mut world.pool_ctx())
        .expect("a batch");
    assert_eq!(result.accepted, vec![high.id()]);
    assert_eq!(result.evicted, vec![from_b.id()]);
    assert_eq!(pool.views_built(), built + 1);
}
