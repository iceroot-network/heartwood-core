//! The pool's rule for `NAME_CLAIM` (`operations.md` 7.12, pool policy): the one transaction two
//! accounts authorize. It is admitted against the holder's confirmed state only; refused, without
//! a score, while the holder has a transaction in the pool or another claim is pending for it; and
//! evicted by a later transaction of the holder. A signature that fails is attributed to the
//! account whose signature it was.

mod common;

use common::*;
use heartwood_crypto::transactions::types::{Operation, RotateTarget};
use heartwood_crypto::transactions::{MemberKey, Transaction, TransactionId};
use heartwood_pool::{Pool, PoolCode};
use heartwood_primitives::{AnySecretKey, KeyRole};

const EXPIRY: u32 = 1_000_000;

struct Fixture {
    world: World,
    holder: Actor,
    claimant: Actor,
    dir: TempDir,
    pool: Pool,
}

/// `alice` is held by an active account whose nonce is 2; the claimant is funded and fresh.
fn fixture(name: &str) -> Fixture {
    let mut world = World::new();
    let holder = Actor::new();
    world.activate(&holder, 400 * ONE_ROOT);
    let register = world.tx(&holder, 2, &|b| b.name_register("alice").expect("a name"));
    world.confirm(&register).expect("a name");
    let claimant = Actor::new();
    world.fund(claimant.address, 300 * ONE_ROOT);
    let dir = TempDir::new(name);
    let pool = pool_in(&dir, |_| {});
    Fixture {
        world,
        holder,
        claimant,
        dir,
        pool,
    }
}

/// The claim of `alice` by `claimant`, authorized by `signer` for the holder at `holder_nonce`.
fn claim(
    world: &World,
    claimant: &Actor,
    holder: &Actor,
    holder_nonce: u64,
    expiry: u32,
    signer: &AnySecretKey,
) -> Transaction<Operation> {
    world.make(claimant.address, 1, &[(0, &claimant.secret)], None, &|b| {
        let authorization = b
            .authorize_name_claim(
                "alice",
                holder.address,
                holder_nonce,
                expiry,
                &[MemberKey {
                    member: 0,
                    secret: signer,
                }],
            )
            .expect("an authorization");
        b.name_claim("alice", holder.address, holder_nonce, expiry, authorization)
            .expect("a claim")
    })
}

fn honest(f: &Fixture) -> Transaction<Operation> {
    claim(
        &f.world,
        &f.claimant,
        &f.holder,
        2,
        EXPIRY,
        &f.holder.secret,
    )
}

fn eviction(pool: &mut Pool, world: &mut World, tx: &Transaction<Operation>) -> Vec<TransactionId> {
    let result = pool
        .add_batch(&[entry(tx)], &mut world.pool_ctx())
        .expect("a batch");
    assert_eq!(result.accepted, vec![tx.id()], "{:?}", result.refused);
    result.evicted
}

#[test]
fn a_claim_is_admitted_against_the_holders_confirmed_state() {
    let mut f = fixture("claim-admit");
    let claim = honest(&f);
    post(&mut f.pool, &mut f.world, &claim).expect("a claim");
    assert!(f.pool.contains(&claim.id()));
    assert_eq!(f.pool.by_sender(&f.claimant.bytes()).len(), 1);
    // The confirmed state is untouched: the holder still holds the name at nonce 2.
    assert_eq!(f.world.nonce(f.holder.address), 2);
    let _ = &f.dir;
}

#[test]
fn a_claim_then_a_holder_transaction_evicts_the_claim() {
    let mut f = fixture("claim-then-tx");
    let claim = honest(&f);
    post(&mut f.pool, &mut f.world, &claim).expect("a claim");
    let sink = Actor::new().address;
    let holders = f.world.transfer(&f.holder, 3, sink, ONE_ROOT);
    let evicted = eviction(&mut f.pool, &mut f.world, &holders);
    assert_eq!(evicted, vec![claim.id()]);
    assert!(!f.pool.contains(&claim.id()));
    assert!(f.pool.contains(&holders.id()));
    assert_eq!(f.pool.size(), 1);
}

#[test]
fn a_holder_transaction_then_a_claim_refuses_the_claim_without_a_score() {
    let mut f = fixture("tx-then-claim");
    let sink = Actor::new().address;
    let holders = f.world.transfer(&f.holder, 3, sink, ONE_ROOT);
    post(&mut f.pool, &mut f.world, &holders).expect("the holder's transaction");
    let claim = honest(&f);
    let refused =
        post(&mut f.pool, &mut f.world, &claim).expect_err("the holder has a transaction");
    assert_eq!(refused.refusal.code, PoolCode::Apply);
    assert_eq!(refused.refusal.reason, "holder_pending");
    assert!(!refused.refusal.attributable);
    assert_eq!(f.pool.size(), 1);
}

#[test]
fn a_claim_and_a_holder_key_rotation_in_both_orders() {
    // The claim first: the rotation is admitted and the claim goes.
    let mut f = fixture("claim-then-rotation");
    let claim_first = honest(&f);
    post(&mut f.pool, &mut f.world, &claim_first).expect("a claim");
    let fresh = key();
    let rotation = f.world.tx(&f.holder, 3, &|b| {
        b.key_rotate(
            RotateTarget::Account,
            b.prove(KeyRole::Account, &fresh).expect("proof"),
        )
        .expect("a rotation")
    });
    let evicted = eviction(&mut f.pool, &mut f.world, &rotation);
    assert_eq!(evicted, vec![claim_first.id()]);
    assert_eq!(f.pool.size(), 1);

    // The rotation first: a claim authorized with the key still on record is refused, and nothing
    // is held against whoever sent it, whatever the authorization.
    let mut f = fixture("rotation-then-claim");
    let fresh = key();
    let rotation = f.world.tx(&f.holder, 3, &|b| {
        b.key_rotate(
            RotateTarget::Account,
            b.prove(KeyRole::Account, &fresh).expect("proof"),
        )
        .expect("a rotation")
    });
    post(&mut f.pool, &mut f.world, &rotation).expect("a rotation");
    for signer in [&f.holder.secret, &fresh] {
        let claim = claim(&f.world, &f.claimant, &f.holder, 2, EXPIRY, signer);
        let refused =
            post(&mut f.pool, &mut f.world, &claim).expect_err("the holder has a rotation");
        assert_eq!(refused.refusal.reason, "holder_pending");
        assert!(!refused.refusal.attributable);
    }
    assert_eq!(f.pool.size(), 1);
}

#[test]
fn a_second_claim_for_the_same_holder_is_refused() {
    let mut f = fixture("claim-twice");
    let first = honest(&f);
    post(&mut f.pool, &mut f.world, &first).expect("a claim");
    let other = Actor::new();
    f.world.fund(other.address, 300 * ONE_ROOT);
    let second = claim(&f.world, &other, &f.holder, 2, EXPIRY, &f.holder.secret);
    let refused = post(&mut f.pool, &mut f.world, &second).expect_err("another claim is pending");
    assert_eq!(refused.refusal.code, PoolCode::Apply);
    assert_eq!(refused.refusal.reason, "claim_pending");
    assert!(!refused.refusal.attributable);
    assert_eq!(f.pool.size(), 1);
}

#[test]
fn a_stale_claim_is_refused_as_stale_before_its_authorization_is_looked_at() {
    let mut f = fixture("claim-stale");
    let stranger = key();
    // The holder's nonce is 2. Bound to 1, and signed by a key that is not the holder's: the
    // staleness answers, so no signature was verified and nobody is scored.
    let stale = claim(&f.world, &f.claimant, &f.holder, 1, EXPIRY, &stranger);
    let refused = post(&mut f.pool, &mut f.world, &stale).expect_err("stale");
    assert_eq!(refused.refusal.reason, "stale_authorization");
    assert!(!refused.refusal.attributable);
    // Not the holder's name, and an authorization that has run out.
    let wrong = f.world.make(
        f.claimant.address,
        1,
        &[(0, &f.claimant.secret)],
        None,
        &|b| {
            let authorization = b
                .authorize_name_claim(
                    "bobby",
                    f.holder.address,
                    2,
                    EXPIRY,
                    &[MemberKey {
                        member: 0,
                        secret: &f.holder.secret,
                    }],
                )
                .expect("an authorization");
            b.name_claim("bobby", f.holder.address, 2, EXPIRY, authorization)
                .expect("a claim")
        },
    );
    assert_eq!(
        reason(&post(&mut f.pool, &mut f.world, &wrong)),
        Some("not_holder")
    );
    let expired = claim(&f.world, &f.claimant, &f.holder, 2, 5, &f.holder.secret);
    assert_eq!(
        reason(&post(&mut f.pool, &mut f.world, &expired)),
        Some("authorization_expired")
    );
    assert_eq!(f.pool.size(), 0);
}

#[test]
fn an_authorization_by_a_key_the_holder_lacks_is_the_senders_failure() {
    let mut f = fixture("claim-bad-authorization");
    // The holder's nonce matches and the holder has nothing pending: the holder's record is
    // certain, so the failed authorization is attributed.
    let unexpected = claim(&f.world, &f.claimant, &f.holder, 2, EXPIRY, &key());
    let refused = post(&mut f.pool, &mut f.world, &unexpected).expect_err("not the holder's key");
    assert_eq!(refused.refusal.code, PoolCode::BadProof);
    assert_eq!(refused.refusal.reason, "bad_authorization");
    assert!(refused.refusal.attributable);
    assert_eq!(f.pool.size(), 0);
}

#[test]
fn the_claimants_later_transactions_follow_the_claim_and_leave_with_it() {
    let mut f = fixture("claim-dependants");
    let claim = honest(&f);
    post(&mut f.pool, &mut f.world, &claim).expect("a claim");
    // On the claimant's view the name is its own now: a second name is refused, a payment is not.
    let name = f.world.tx(&f.claimant, 2, &|b| {
        b.name_register("bobby").expect("a name")
    });
    assert_eq!(
        reason(&post(&mut f.pool, &mut f.world, &name)),
        Some("already_has_name")
    );
    let sink = Actor::new().address;
    let payment = f.world.transfer(&f.claimant, 2, sink, ONE_ROOT);
    post(&mut f.pool, &mut f.world, &payment).expect("a payment after the claim");
    assert_eq!(f.pool.size(), 2);
    // The holder's own transaction takes the claim out, and the payment that needed it.
    let holders = f.world.transfer(&f.holder, 3, sink, ONE_ROOT);
    let mut evicted = eviction(&mut f.pool, &mut f.world, &holders);
    evicted.sort();
    let mut expected = vec![claim.id(), payment.id()];
    expected.sort();
    assert_eq!(evicted, expected);
    assert_eq!(f.pool.size(), 1);
}

#[test]
fn a_claim_leaves_the_pool_when_its_holder_moves_on_in_a_block() {
    let mut f = fixture("claim-stale-later");
    let claim = honest(&f);
    post(&mut f.pool, &mut f.world, &claim).expect("a claim");
    // A block this node did not build confirms a transaction of the holder.
    let sink = Actor::new().address;
    let holders = f.world.transfer(&f.holder, 3, sink, ONE_ROOT);
    f.world
        .confirm(&holders)
        .expect("the holder's transaction in a block");
    let changes = f
        .pool
        .clean_up(&mut f.world.pool_ctx())
        .expect("a clean-up");
    assert_eq!(changes.removed, vec![claim.id()]);
    assert_eq!(f.pool.size(), 0);
}

#[test]
fn a_forged_claim_leaves_the_pool() {
    let mut f = fixture("claim-forged");
    let claim = honest(&f);
    post(&mut f.pool, &mut f.world, &claim).expect("a claim");
    f.world.confirm(&claim).expect("the claim in a block");
    let changes = f
        .pool
        .remove_forged(&[claim.id()], &mut f.world.pool_ctx())
        .expect("remove forged");
    assert_eq!(changes.removed, vec![claim.id()]);
    assert_eq!(f.pool.size(), 0);
}

#[test]
fn a_claim_and_the_holders_transaction_in_one_batch_leave_only_the_transaction_accepted() {
    let mut f = fixture("claim-batch");
    let claim = honest(&f);
    let sink = Actor::new().address;
    let holders = f.world.transfer(&f.holder, 3, sink, ONE_ROOT);
    let result = f
        .pool
        .add_batch(&[entry(&claim), entry(&holders)], &mut f.world.pool_ctx())
        .expect("a batch");
    // The claim was admitted and then voided inside the batch: it is refused like a claim that
    // came second, never announced as accepted, and not reported as evicted.
    assert_eq!(result.accepted, vec![holders.id()]);
    assert_eq!(result.broadcast, vec![holders.id()]);
    assert!(result.evicted.is_empty());
    assert_eq!(result.refused.len(), 1);
    assert_eq!(result.refused[0].index, 0);
    assert_eq!(result.refused[0].refusal.reason, "holder_pending");
    assert_eq!(f.pool.size(), 1);
}

#[test]
fn the_room_a_voided_claim_leaves_is_counted_before_anything_else_is_evicted() {
    let mut world = World::new();
    let (holder, claimant, other, sink) = (Actor::new(), Actor::new(), Actor::new(), Actor::new());
    world.activate(&holder, 400 * ONE_ROOT);
    world.activate(&other, 100 * ONE_ROOT);
    let register = world.tx(&holder, 2, &|b| b.name_register("alice").expect("a name"));
    world.confirm(&register).expect("a name");
    world.fund(claimant.address, 300 * ONE_ROOT);
    let dir = TempDir::new("claim-room");
    let mut pool = pool_in(&dir, |options| options.max_transactions_in_pool = 2);
    let claim = world.make(claimant.address, 1, &[(0, &claimant.secret)], None, &|b| {
        let authorization = b
            .authorize_name_claim(
                "alice",
                holder.address,
                2,
                EXPIRY,
                &[MemberKey {
                    member: 0,
                    secret: &holder.secret,
                }],
            )
            .expect("an authorization");
        b.name_claim("alice", holder.address, 2, EXPIRY, authorization)
            .expect("a claim")
    });
    let floor = heartwood_transactions::handlers::transaction::fee_floor(
        &world.apply_ctx(),
        &world.transfer(&other, 2, sink.address, 7),
    )
    .expect("floor");
    let others = world.transfer_with_fee(&other, 2, sink.address, floor + 50);
    post(&mut pool, &mut world, &claim).expect("a claim");
    post(&mut pool, &mut world, &others).expect("another sender's transaction");
    assert_eq!(pool.size(), 2);
    // The pool is full, and the holder pays less than the other sender: the claim it voids is the
    // room it needs, and the other sender's transaction stays.
    let holders = world.transfer_with_fee(&holder, 3, sink.address, floor);
    let result = pool
        .add_batch(&[entry(&holders)], &mut world.pool_ctx())
        .expect("a batch");
    assert_eq!(result.accepted, vec![holders.id()]);
    assert_eq!(result.evicted, vec![claim.id()]);
    assert!(pool.contains(&others.id()));
    assert_eq!(pool.size(), 2);
}
