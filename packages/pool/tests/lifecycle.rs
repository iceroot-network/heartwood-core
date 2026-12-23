//! The pool through a chain's life: transactions forged, made stale or old; a reverted block put
//! back; the collation of a block candidate; a restart; and what a peer is offered.

mod common;

use common::*;
use heartwood_crypto::Milestones;
use heartwood_crypto::transactions::types::{Operation, RotateTarget};
use heartwood_crypto::transactions::{Transaction, TransactionId};
use heartwood_pool::{Entry, Storage};
use heartwood_primitives::{Hrp, KeyRole};
use heartwood_state::finality::stall::Pause;
use heartwood_state::{BlockScope, TransactionHandlers};
use heartwood_transactions::Handlers;
use heartwood_transactions::handlers::transaction::fee_floor;

fn ids(transactions: &[&Transaction<Operation>]) -> Vec<TransactionId> {
    transactions.iter().map(|tx| tx.id()).collect()
}

fn rows(dir: &TempDir) -> usize {
    let path = dir.path().join("pool").join("pool.sqlite");
    Storage::open(&path, None)
        .expect("storage")
        .all()
        .expect("rows")
        .len()
}

fn small_blocks(world: &mut World, extra: &str) {
    let text = MILESTONES.replace("\"block.maxTransactions\": 150,", extra);
    world.milestones = Box::leak(Box::new(
        Milestones::load(&text, Hrp::Tice).expect("milestones"),
    ));
}

#[test]
fn forged_transactions_leave_and_the_rest_stays_in_order() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("life-forged");
    let mut pool = pool_in(&dir, |_| {});
    let txs: Vec<_> = (2..=4)
        .map(|n| world.transfer(&a, n, b.address, ONE_ROOT))
        .collect();
    let batch: Vec<Entry> = txs.iter().map(entry).collect();
    pool.add_batch(&batch, &mut world.pool_ctx())
        .expect("a batch");
    assert_eq!(rows(&dir), 3);

    world.confirm(&txs[0]).expect("a block");
    let changes = pool
        .remove_forged(&[txs[0].id()], &mut world.pool_ctx())
        .expect("remove forged");
    assert_eq!(changes.removed, vec![txs[0].id()]);
    assert_eq!(pool.by_sender(&a.bytes()).len(), 2);
    assert_eq!(rows(&dir), 2);
    // An id the pool does not hold is nothing to it.
    let none = pool
        .remove_forged(&[TransactionId([9; 32])], &mut world.pool_ctx())
        .expect("remove forged");
    assert!(none.removed.is_empty());
}

#[test]
fn a_clean_up_drops_the_used_nonces_and_what_no_longer_applies() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("life-stale");
    let mut pool = pool_in(&dir, |_| {});
    let ours: Vec<_> = (2..=4)
        .map(|n| world.transfer(&a, n, b.address, ONE_ROOT))
        .collect();
    let batch: Vec<Entry> = ours.iter().map(entry).collect();
    pool.add_batch(&batch, &mut world.pool_ctx())
        .expect("a batch");

    // A block of someone else's builds uses nonce 2 with another transaction: ours at nonce 2 is
    // done with, the two after it still apply in order.
    let theirs = world.transfer(&a, 2, b.address, 2 * ONE_ROOT);
    world.confirm(&theirs).expect("a block");
    let changes = pool.clean_up(&mut world.pool_ctx()).expect("a clean-up");
    assert_eq!(changes.removed, vec![ours[0].id()]);
    assert_eq!(pool.by_sender(&a.bytes()).len(), 2);
    assert_eq!(rows(&dir), 2);

    // The account is nearly emptied by a block that used nonce 3: ours at nonce 3 is done with
    // and the one at nonce 4 can no longer be paid for.
    let drain = world.transfer(&a, 3, b.address, 978 * ONE_ROOT / 10);
    world.confirm(&drain).expect("a block");
    let changes = pool.clean_up(&mut world.pool_ctx()).expect("a clean-up");
    assert_eq!(changes.removed, vec![ours[1].id(), ours[2].id()]);
    assert_eq!(pool.size(), 0);
    assert_eq!(rows(&dir), 0);
}

#[test]
fn old_transactions_are_dropped() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("life-old");
    let mut pool = pool_in(&dir, |options| options.max_transaction_age = 5);
    let first = world.transfer(&a, 2, b.address, ONE_ROOT);
    let second = world.transfer(&a, 3, b.address, ONE_ROOT);
    post(&mut pool, &mut world, &first).expect("admitted");
    world.advance(3);
    post(&mut pool, &mut world, &second).expect("admitted later");
    world.advance(2);
    // The first is five blocks old, the second two.
    let changes = pool.clean_up(&mut world.pool_ctx()).expect("a clean-up");
    assert_eq!(changes.removed, vec![first.id(), second.id()]);
    assert_eq!(pool.size(), 0);
}

#[test]
fn a_reverted_block_comes_back_ahead_of_what_followed_it() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("life-readd");
    let mut pool = pool_in(&dir, |_| {});
    let txs: Vec<_> = (2..=5)
        .map(|n| world.transfer(&a, n, b.address, ONE_ROOT))
        .collect();
    let batch: Vec<Entry> = txs.iter().map(entry).collect();
    pool.add_batch(&batch, &mut world.pool_ctx())
        .expect("a batch");

    let (ledger, tip) = (world.ledger.clone(), world.tip);
    for tx in &txs[..2] {
        world.confirm(tx).expect("a block");
    }
    pool.remove_forged(&ids(&[&txs[0], &txs[1]]), &mut world.pool_ctx())
        .expect("remove forged");
    assert_eq!(pool.by_sender(&a.bytes()).len(), 2);

    // The block is reverted: its transactions come back ahead of the two that follow.
    world.ledger = ledger;
    world.tip = tip;
    let changes = pool
        .readd(&[entry(&txs[0]), entry(&txs[1])], &mut world.pool_ctx())
        .expect("readd");
    assert_eq!(changes.added, vec![txs[0].id(), txs[1].id()]);
    assert!(changes.removed.is_empty());
    let expected: Vec<Vec<u8>> = txs.iter().map(|tx| tx.bytes().to_vec()).collect();
    assert_eq!(pool.by_sender(&a.bytes()), expected);
    assert_eq!(rows(&dir), 4);
    // The rows are in queue order: a restart takes all four back, in order, on that state.
    drop(pool);
    let mut restarted = pool_in(&dir, |_| {});
    let restored = restarted.restore(&mut world.pool_ctx()).expect("restore");
    assert_eq!(restored.added, ids(&txs.iter().collect::<Vec<_>>()));
    assert!(restored.removed.is_empty());
    let mut pool = restarted;
    // Nothing doubles when they come back again.
    let again = pool
        .readd(&[entry(&txs[0])], &mut world.pool_ctx())
        .expect("readd");
    assert!(again.added.is_empty());
    assert_eq!(pool.size(), 4);
}

/// A pool that held `a`'s nonces `2..=last`, the first `forged` of which were in a block that is
/// now reverted; the other branch used the nonces `2..2 + used` with transfers of its own.
struct Switched {
    dir: TempDir,
    pool: heartwood_pool::Pool,
    reverted: Vec<Transaction<Operation>>,
    held: Vec<Transaction<Operation>>,
}

fn switched(world: &mut World, name: &str, forged: usize, used: u64, last: u64) -> Switched {
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new(name);
    let mut pool = pool_in(&dir, |_| {});
    let txs: Vec<_> = (2..=last)
        .map(|n| world.transfer(&a, n, b.address, ONE_ROOT))
        .collect();
    let batch: Vec<Entry> = txs.iter().map(entry).collect();
    pool.add_batch(&batch, &mut world.pool_ctx())
        .expect("a batch");

    let (ledger, tip) = (world.ledger.clone(), world.tip);
    for tx in &txs[..forged] {
        world.confirm(tx).expect("a block");
    }
    let gone: Vec<TransactionId> = txs[..forged].iter().map(|tx| tx.id()).collect();
    pool.remove_forged(&gone, &mut world.pool_ctx())
        .expect("remove forged");
    // The block is reverted and another branch uses the first `used` nonces with other transfers.
    world.ledger = ledger;
    world.tip = tip;
    for nonce in 2..2 + used {
        let other = world.transfer(&a, nonce, b.address, 2 * ONE_ROOT);
        world.confirm(&other).expect("a block of the other branch");
    }
    Switched {
        dir,
        pool,
        reverted: txs[..forged].to_vec(),
        held: txs[forged..].to_vec(),
    }
}

#[test]
fn a_re_added_transaction_whose_nonce_is_used_leaves_the_queue_alone() {
    let mut world = World::new();
    let mut s = switched(&mut world, "life-readd-used", 1, 1, 4);
    let sender = s.held[0].unsigned().sender;
    let before: Vec<Vec<u8>> = s.held.iter().map(|tx| tx.bytes().to_vec()).collect();
    assert_eq!(s.pool.by_sender(&sender), before);

    let changes = s
        .pool
        .readd(&[entry(&s.reverted[0])], &mut world.pool_ctx())
        .expect("readd");
    assert!(changes.added.is_empty());
    assert!(changes.removed.is_empty());
    assert_eq!(s.pool.by_sender(&sender), before);
    assert_eq!(rows(&s.dir), 2);
    // A restart brings both back, in order, on the state of the other branch.
    let held = ids(&s.held.iter().collect::<Vec<_>>());
    drop(s.pool);
    let mut restarted = pool_in(&s.dir, |_| {});
    let restored = restarted.restore(&mut world.pool_ctx()).expect("restore");
    assert_eq!(restored.added, held);
    assert!(restored.removed.is_empty());
}

#[test]
fn a_re_added_run_keeps_what_still_applies_of_it_and_what_the_sender_held() {
    let mut world = World::new();
    // Nonces 2 and 3 were in the reverted block, the other branch used 2 only, 4 is held.
    let mut s = switched(&mut world, "life-readd-partial", 2, 1, 4);
    let sender = s.held[0].unsigned().sender;
    let changes = s
        .pool
        .readd(
            &[entry(&s.reverted[0]), entry(&s.reverted[1])],
            &mut world.pool_ctx(),
        )
        .expect("readd");
    assert_eq!(changes.added, vec![s.reverted[1].id()]);
    assert!(changes.removed.is_empty());
    let expected: Vec<Vec<u8>> = [&s.reverted[1], &s.held[0]]
        .iter()
        .map(|tx| tx.bytes().to_vec())
        .collect();
    assert_eq!(s.pool.by_sender(&sender), expected);
    assert_eq!(rows(&s.dir), 2);
}

#[test]
fn a_re_added_run_whose_nonces_are_all_used_changes_nothing() {
    let mut world = World::new();
    let mut s = switched(&mut world, "life-readd-all-used", 2, 2, 4);
    let sender = s.held[0].unsigned().sender;
    let before: Vec<Vec<u8>> = s.held.iter().map(|tx| tx.bytes().to_vec()).collect();
    let run = [entry(&s.reverted[0]), entry(&s.reverted[1])];
    for _ in 0..2 {
        let changes = s.pool.readd(&run, &mut world.pool_ctx()).expect("readd");
        assert!(changes.added.is_empty());
        assert!(changes.removed.is_empty());
        assert_eq!(s.pool.by_sender(&sender), before);
    }
    assert_eq!(rows(&s.dir), 1);
}

#[test]
fn a_collation_takes_the_highest_fee_first_and_every_candidate_applies_in_order() {
    let mut world = World::new();
    let (a, b, c, sink) = (Actor::new(), Actor::new(), Actor::new(), Actor::new());
    for who in [&a, &b, &c] {
        world.activate(who, 100 * ONE_ROOT);
    }
    let floor =
        fee_floor(&world.apply_ctx(), &world.transfer(&a, 2, sink.address, 7)).expect("floor");
    let dir = TempDir::new("life-collate");
    let mut pool = pool_in(&dir, |_| {});
    let a2 = world.transfer_with_fee(&a, 2, sink.address, floor);
    let a3 = world.transfer_with_fee(&a, 3, sink.address, floor + 1_000);
    let b2 = world.transfer_with_fee(&b, 2, sink.address, floor + 500);
    let c2 = world.transfer_with_fee(&c, 2, sink.address, floor + 100);
    let batch: Vec<Entry> = [&a2, &a3, &b2, &c2].into_iter().map(entry).collect();
    let result = pool
        .add_batch(&batch, &mut world.pool_ctx())
        .expect("a batch");
    assert_eq!(result.accepted.len(), 4);

    let collated = pool.collate(&mut world.pool_ctx(), &[]).expect("collate");
    let expected: Vec<Vec<u8>> = [&b2, &c2, &a2, &a3]
        .iter()
        .map(|tx| tx.bytes().to_vec())
        .collect();
    assert_eq!(collated.candidates, expected);
    assert!(collated.removed.is_empty());
    assert_eq!(pool.from_highest_priority(), expected);
    assert_eq!(
        pool.size(),
        4,
        "the candidates stay until a block forges them"
    );

    // Every candidate applies, in this order, with the rules of a block.
    let mut ledger = world.ledger.clone();
    let ctx = world.apply_ctx();
    for bytes in &collated.candidates {
        let tx = Transaction::<Operation>::decode(bytes, &common::rules()).expect("decodes");
        Handlers
            .apply(&ctx, &mut ledger, &tx, &mut BlockScope::plain(Pause::Free))
            .expect("applies in a block");
    }

    // One in `exclude` is left out, with the later ones of its sender.
    let collated = pool
        .collate(&mut world.pool_ctx(), &[a2.id()])
        .expect("collate");
    let expected: Vec<Vec<u8>> = [&b2, &c2].iter().map(|tx| tx.bytes().to_vec()).collect();
    assert_eq!(collated.candidates, expected);
    assert_eq!(pool.size(), 4);
}

#[test]
fn a_collation_stops_at_the_blocks_limits() {
    let mut world = World::new();
    let (a, b, c, sink) = (Actor::new(), Actor::new(), Actor::new(), Actor::new());
    for who in [&a, &b, &c] {
        world.activate(who, 100 * ONE_ROOT);
    }
    let dir = TempDir::new("life-limits");
    let mut pool = pool_in(&dir, |_| {});
    let txs = [
        world.transfer(&a, 2, sink.address, 7),
        world.transfer(&b, 2, sink.address, 7),
        world.transfer(&c, 2, sink.address, 7),
    ];
    let batch: Vec<Entry> = txs.iter().map(entry).collect();
    pool.add_batch(&batch, &mut world.pool_ctx())
        .expect("a batch");
    let length = txs[0].len();

    small_blocks(&mut world, "\"block.maxTransactions\": 2,");
    let collated = pool.collate(&mut world.pool_ctx(), &[]).expect("collate");
    assert_eq!(collated.candidates.len(), 2);
    assert_eq!(
        pool.unconfirmed(&[], world.milestones.at(world.tip + 1))
            .len(),
        2
    );

    let bytes = format!(
        "\"block.maxPayload\": {}, \"block.maxTransactions\": 150,",
        2 * length + 5
    );
    let text = MILESTONES
        .replace("\"block.maxPayload\": 4194304,", "")
        .replace("\"block.maxTransactions\": 150,", &bytes);
    world.milestones = Box::leak(Box::new(
        Milestones::load(&text, Hrp::Tice).expect("milestones"),
    ));
    let collated = pool.collate(&mut world.pool_ctx(), &[]).expect("collate");
    assert_eq!(
        collated.candidates.len(),
        2,
        "the third does not fit the payload"
    );
    assert_eq!(
        pool.unconfirmed(&[], world.milestones.at(world.tip + 1))
            .len(),
        2
    );
}

#[test]
fn a_collation_removes_what_fails_and_verifies_the_signatures_again() {
    let mut world = World::new();
    let (a, b, c) = (Actor::new(), Actor::new(), Actor::new());
    for who in [&a, &b, &c] {
        world.activate(who, 100 * ONE_ROOT);
    }
    let dir = TempDir::new("life-fails");
    let mut pool = pool_in(&dir, |_| {});
    // a: two transfers signed by the account key; c: one.
    let a2 = world.transfer(&a, 2, b.address, ONE_ROOT);
    let a3 = world.transfer(&a, 3, b.address, ONE_ROOT);
    let c2 = world.transfer(&c, 2, b.address, ONE_ROOT);
    let batch: Vec<Entry> = [&a2, &a3, &c2].into_iter().map(entry).collect();
    pool.add_batch(&batch, &mut world.pool_ctx())
        .expect("a batch");

    // A block that this node did not build rotates a's account key at nonce 2. Ours at nonce 2 is
    // done with; the one at nonce 3 still applies without a signature but was signed by the key
    // that was replaced.
    let fresh = key();
    let rotation = world.tx(&a, 2, &|builder| {
        builder
            .key_rotate(
                RotateTarget::Account,
                builder.prove(KeyRole::Account, &fresh).expect("proof"),
            )
            .expect("a rotation")
    });
    world.confirm(&rotation).expect("a block");
    let changes = pool.clean_up(&mut world.pool_ctx()).expect("a clean-up");
    assert_eq!(changes.removed, vec![a2.id()]);
    assert!(pool.contains(&a3.id()));

    let collated = pool.collate(&mut world.pool_ctx(), &[]).expect("collate");
    assert_eq!(collated.candidates, vec![c2.bytes().to_vec()]);
    assert_eq!(collated.removed, vec![a3.id()]);
    assert!(!pool.contains(&a3.id()));
    assert_eq!(rows(&dir), 1);
}

#[test]
fn a_restarted_pool_takes_back_what_still_applies() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("life-restore");
    let txs: Vec<_> = (2..=4)
        .map(|n| world.transfer(&a, n, b.address, ONE_ROOT))
        .collect();
    {
        let mut pool = pool_in(&dir, |_| {});
        let batch: Vec<Entry> = txs.iter().map(entry).collect();
        pool.add_batch(&batch, &mut world.pool_ctx())
            .expect("a batch");
    }
    // The node restarts with nonce 2 confirmed meanwhile.
    world.confirm(&txs[0]).expect("a block");
    let mut pool = pool_in(&dir, |_| {});
    assert_eq!(pool.size(), 0);
    let changes = pool.restore(&mut world.pool_ctx()).expect("restore");
    assert_eq!(changes.added, vec![txs[1].id(), txs[2].id()]);
    assert_eq!(changes.removed, vec![txs[0].id()]);
    assert_eq!(pool.size(), 2);
    assert_eq!(rows(&dir), 2);
    pool.flush().expect("flush");
    assert_eq!((pool.size(), rows(&dir)), (0, 0));
}

#[test]
fn what_a_peer_is_offered_is_in_priority_order_and_leaves_out_what_it_has() {
    let mut world = World::new();
    let (a, b, sink) = (Actor::new(), Actor::new(), Actor::new());
    for who in [&a, &b] {
        world.activate(who, 100 * ONE_ROOT);
    }
    let floor =
        fee_floor(&world.apply_ctx(), &world.transfer(&a, 2, sink.address, 7)).expect("floor");
    let dir = TempDir::new("life-offer");
    let mut pool = pool_in(&dir, |_| {});
    let low = world.transfer_with_fee(&a, 2, sink.address, floor);
    let high = world.transfer_with_fee(&b, 2, sink.address, floor + 9);
    pool.add_batch(&[entry(&low), entry(&high)], &mut world.pool_ctx())
        .expect("a batch");
    let params = world.milestones.at(world.tip + 1);
    assert_eq!(
        pool.unconfirmed(&[], params),
        vec![high.bytes().to_vec(), low.bytes().to_vec()]
    );
    assert_eq!(
        pool.unconfirmed(&[high.id()], params),
        vec![low.bytes().to_vec()]
    );
    assert_eq!(pool.by_arrival(1, 5), vec![high.id()]);
    assert_eq!(pool.by_arrival(0, 1), vec![low.id()]);
}

#[test]
fn a_restart_does_not_make_transactions_younger() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("life-age");
    let tx = world.transfer(&a, 2, b.address, ONE_ROOT);
    {
        let mut pool = pool_in(&dir, |options| options.max_transaction_age = 5);
        post(&mut pool, &mut world, &tx).expect("admitted at height 10");
    }
    world.advance(4);
    let mut pool = pool_in(&dir, |options| options.max_transaction_age = 5);
    pool.restore(&mut world.pool_ctx())
        .expect("restore at height 14");
    assert_eq!(pool.size(), 1);
    world.advance(1);
    let changes = pool.clean_up(&mut world.pool_ctx()).expect("a clean-up");
    assert_eq!(
        changes.removed,
        vec![tx.id()],
        "five blocks after it was admitted"
    );
}

#[test]
fn a_peer_is_never_offered_a_transaction_without_the_earlier_ones_of_its_sender() {
    let mut world = World::new();
    let (a, b, sink) = (Actor::new(), Actor::new(), Actor::new());
    for who in [&a, &b] {
        world.activate(who, 100 * ONE_ROOT);
    }
    let dir = TempDir::new("life-gap");
    let mut pool = pool_in(&dir, |_| {});
    // a's first is long (many recipients) and its second short; the payload fits two short ones.
    let big = world.tx(&a, 2, &|builder| {
        let lines: Vec<_> = (0..200u8)
            .map(|n| {
                (
                    heartwood_primitives::Address::from_bytes([n + 1; 32]),
                    heartwood_primitives::Amount::new(1),
                )
            })
            .collect();
        builder.transfer(&lines).expect("a transfer")
    });
    let small = world.transfer(&a, 3, sink.address, 7);
    let other = world.transfer(&b, 2, sink.address, 7);
    assert!(big.len() > small.len() * 2);
    let batch: Vec<Entry> = [&big, &small, &other].into_iter().map(entry).collect();
    let result = pool
        .add_batch(&batch, &mut world.pool_ctx())
        .expect("a batch");
    assert_eq!(result.accepted.len(), 3);
    let limit = small.len() * 2 + 10;
    let text = MILESTONES.replace(
        "\"block.maxPayload\": 4194304,",
        &format!("\"block.maxPayload\": {limit},"),
    );
    world.milestones = Box::leak(Box::new(
        Milestones::load(&text, Hrp::Tice).expect("milestones"),
    ));
    let params = world.milestones.at(world.tip + 1);
    assert_eq!(pool.unconfirmed(&[], params), vec![other.bytes().to_vec()]);
    let collated = pool.collate(&mut world.pool_ctx(), &[]).expect("collate");
    assert_eq!(collated.candidates, vec![other.bytes().to_vec()]);
    assert!(collated.removed.is_empty());
    assert_eq!(pool.size(), 3);
}

#[test]
fn a_restart_keeps_votes_before_any_attestation_has_arrived_and_a_pool_that_is_off_keeps_its_rows()
{
    let mut world = World::new();
    let (v, w, b) = (Actor::new(), Actor::new(), Actor::new());
    world.register_validator(&v, "vera", &key(), &key());
    world.register_validator(&w, "wolf", &key(), &key());
    world.activate(&b, 100 * ONE_ROOT);
    world.online.set(v.bytes(), 7, "0.1.0".to_owned());
    let dir = TempDir::new("life-offline-restore");
    let vote = world.tx(&b, 2, &|builder| {
        builder.vote(&[("vera", 10_000)]).expect("a vote")
    });
    {
        let mut pool = pool_in(&dir, |_| {});
        post(&mut pool, &mut world, &vote).expect("vera is online");
    }
    // The node starts: its record of online validators is empty, and the vote is taken back.
    world.online = heartwood_pool::ValidatorVersions::new();
    {
        // Off, the pool puts nothing back and does not touch what it stored.
        let mut off = pool_in(&dir, |options| options.enabled = false);
        let changes = off.restore(&mut world.pool_ctx()).expect("restore");
        assert!(changes.added.is_empty() && changes.removed.is_empty());
        assert_eq!(off.size(), 0);
    }
    assert_eq!(rows(&dir), 1);
    let mut pool = pool_in(&dir, |_| {});
    let changes = pool.restore(&mut world.pool_ctx()).expect("restore");
    assert_eq!(changes.added, vec![vote.id()]);
    assert!(changes.removed.is_empty());
    // A new vote is still judged by the record, which is empty.
    let again = world.tx(&b, 3, &|builder| {
        builder.vote(&[("wolf", 10_000)]).expect("a vote")
    });
    assert_eq!(
        reason(&post(&mut pool, &mut world, &again)),
        Some("validator_offline")
    );
}

#[test]
fn a_re_add_keeps_to_the_senders_share() {
    let mut world = World::new();
    let (a, b) = (Actor::new(), Actor::new());
    world.activate(&a, 100 * ONE_ROOT);
    let dir = TempDir::new("life-readd-share");
    let mut pool = pool_in(&dir, |options| options.max_transactions_per_sender = 3);
    let txs: Vec<_> = (2..=5)
        .map(|n| world.transfer(&a, n, b.address, ONE_ROOT))
        .collect();
    let (ledger, tip) = (world.ledger.clone(), world.tip);
    for tx in &txs {
        world.confirm(tx).expect("a block");
    }
    world.ledger = ledger;
    world.tip = tip;
    let batch: Vec<Entry> = txs.iter().map(entry).collect();
    let kept = world.ledger.clone();
    let changes = pool.readd(&batch, &mut world.pool_ctx()).expect("readd");
    assert_eq!(world.ledger, kept, "a re-add leaves the ledger as it was");
    assert_eq!(changes.added, ids(&[&txs[0], &txs[1], &txs[2]]));
    assert_eq!(pool.size(), 3);
}

/// The share and the pool's size hold for the re-added run and what the sender held after it
/// together: the held transactions past the cut go.
#[test]
fn a_re_add_ahead_of_held_transactions_keeps_to_the_share_and_the_pools_size() {
    for (share, size) in [(3, 100), (100, 3)] {
        let mut world = World::new();
        let (a, b) = (Actor::new(), Actor::new());
        world.activate(&a, 100 * ONE_ROOT);
        let dir = TempDir::new("life-readd-held");
        let mut pool = pool_in(&dir, |options| {
            options.max_transactions_per_sender = share;
            options.max_transactions_in_pool = size;
        });
        let txs: Vec<_> = (2..=6)
            .map(|n| world.transfer(&a, n, b.address, ONE_ROOT))
            .collect();
        let (ledger, tip) = (world.ledger.clone(), world.tip);
        for tx in &txs[..2] {
            world.confirm(tx).expect("a block");
        }
        let held: Vec<Entry> = txs[2..].iter().map(entry).collect();
        pool.add_batch(&held, &mut world.pool_ctx())
            .expect("a batch");
        assert_eq!(pool.size(), 3);
        // The block of the first two is reverted: they come back ahead of the three held.
        world.ledger = ledger;
        world.tip = tip;
        let changes = pool
            .readd(&[entry(&txs[0]), entry(&txs[1])], &mut world.pool_ctx())
            .expect("readd");
        assert_eq!(changes.added, ids(&[&txs[0], &txs[1]]), "{share} {size}");
        assert_eq!(changes.removed, ids(&[&txs[3], &txs[4]]), "{share} {size}");
        let expected: Vec<Vec<u8>> = txs[..3].iter().map(|tx| tx.bytes().to_vec()).collect();
        assert_eq!(pool.by_sender(&a.bytes()), expected);
        assert_eq!(pool.size(), 3);
        assert_eq!(rows(&dir), 3);
    }
}
