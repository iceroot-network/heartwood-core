//! The pool against a model of its own bookkeeping, over seeded random runs of ordinary
//! operations: transfers of three funded senders at random fees, blocks collated from the pool and
//! confirmed, blocks made by someone else, clean-ups and restarts. After every step the storage
//! holds exactly the transactions the pool holds, each sender's queue is the unbroken run of
//! nonces after the confirmed one, the pool's limits hold, and a restarted pool holds what the
//! pool held. Every transaction is made and signed honestly.

mod common;

use std::collections::BTreeSet;

use common::*;
use heartwood_crypto::transactions::types::Operation;
use heartwood_crypto::transactions::{Transaction, TransactionId};
use heartwood_pool::{Pool, Storage};
use heartwood_transactions::handlers::transaction::fee_floor;

const SENDERS: usize = 3;
const IN_POOL: usize = 5;
const PER_SENDER: usize = 4;

/// A xorshift generator: the runs are the same on every machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).expect("a small count")).expect("an index")
    }
}

fn tune(options: &mut heartwood_pool::Options) {
    options.max_transactions_in_pool = IN_POOL;
    options.max_transactions_per_sender = PER_SENDER;
}

fn decode(world: &World, bytes: &[u8]) -> Transaction<Operation> {
    Transaction::<Operation>::decode(bytes, &world.rules).expect("a transaction of the pool")
}

fn stored_ids(dir: &TempDir) -> BTreeSet<TransactionId> {
    let path = dir.path().join("pool").join("pool.sqlite");
    Storage::open(&path, None)
        .expect("storage")
        .all()
        .expect("rows")
        .into_iter()
        .map(|row| row.id)
        .collect()
}

fn held_ids(pool: &Pool, world: &World) -> BTreeSet<TransactionId> {
    pool.from_highest_priority()
        .iter()
        .map(|bytes| decode(world, bytes).id())
        .collect()
}

fn queues(pool: &Pool, world: &World, senders: &[Actor]) -> Vec<Vec<TransactionId>> {
    senders
        .iter()
        .map(|sender| {
            pool.by_sender(&sender.bytes())
                .iter()
                .map(|bytes| decode(world, bytes).id())
                .collect()
        })
        .collect()
}

fn check(pool: &Pool, world: &World, dir: &TempDir, senders: &[Actor], note: &str) {
    let held = held_ids(pool, world);
    assert_eq!(held.len(), pool.size(), "{note}: size");
    assert_eq!(stored_ids(dir), held, "{note}: the storage and the pool");
    assert!(pool.size() <= IN_POOL, "{note}: the pool's size");
    for sender in senders {
        let queue = pool.by_sender(&sender.bytes());
        assert!(queue.len() <= PER_SENDER, "{note}: the sender's share");
        let base = world.nonce(sender.address);
        for (place, bytes) in queue.iter().enumerate() {
            let expected = base + 1 + u64::try_from(place).expect("a place");
            assert_eq!(
                decode(world, bytes).unsigned().nonce,
                expected,
                "{note}: the queue is the unbroken run after the confirmed nonce"
            );
        }
    }
}

fn run(seed: u64) {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut world = World::new();
    let senders: Vec<Actor> = (0..SENDERS).map(|_| Actor::new()).collect();
    for sender in &senders {
        world.activate(sender, 1_000 * ONE_ROOT);
    }
    let sink = Actor::new();
    let floor = fee_floor(
        &world.apply_ctx(),
        &world.transfer(&senders[0], 2, sink.address, 1),
    )
    .expect("a floor");
    let dir = TempDir::new(&format!("model-{seed}"));
    let mut pool = pool_in(&dir, tune);

    for step in 0..40 {
        let note = format!("seed {seed}, step {step}");
        match rng.below(14) {
            // A transfer at a random fee, at the next nonce the sender's queue allows.
            0..=8 => {
                let at = rng.below(SENDERS);
                let sender = &senders[at];
                let queued = u64::try_from(pool.by_sender(&sender.bytes()).len()).expect("a count");
                let nonce = world.nonce(sender.address) + 1 + queued;
                let to = if rng.below(2) == 0 {
                    senders[rng.below(SENDERS)].address
                } else {
                    sink.address
                };
                let extra = u128::try_from(rng.below(9)).expect("a small fee") * (floor / 4);
                let transaction = world.transfer_with_fee(sender, nonce, to, floor + extra);
                let kept = world.ledger.clone();
                let _ = post(&mut pool, &mut world, &transaction);
                assert_eq!(
                    world.ledger, kept,
                    "{note}: a post leaves the ledger as it was"
                );
            }
            // A block collated from the pool and confirmed.
            9 | 10 => {
                let kept = world.ledger.clone();
                let collated = pool
                    .collate(&mut world.pool_ctx(), &[])
                    .expect("a collation");
                assert_eq!(
                    world.ledger, kept,
                    "{note}: a collation leaves the ledger as it was"
                );
                // The same collation on a private copy of the ledger names the same candidates
                // (when the first removed nothing, the pool is as it was).
                if collated.removed.is_empty() {
                    let mut copy = kept.clone();
                    let mut ctx = world.pool_ctx();
                    ctx.ledger = &mut copy;
                    let again = pool.collate(&mut ctx, &[]).expect("a collation");
                    assert_eq!(again.candidates, collated.candidates, "{note}: on a copy");
                }
                let mut forged = Vec::new();
                for bytes in &collated.candidates {
                    let transaction = decode(&world, bytes);
                    world
                        .confirm(&transaction)
                        .unwrap_or_else(|error| panic!("{note}: a candidate fails: {error:?}"));
                    forged.push(transaction.id());
                }
                let kept = world.ledger.clone();
                pool.remove_forged(&forged, &mut world.pool_ctx())
                    .expect("remove forged");
                assert_eq!(
                    world.ledger, kept,
                    "{note}: a sweep leaves the ledger as it was"
                );
            }
            // A block of someone else's: the sender's next nonce is used by a transaction the
            // pool does not hold.
            11 | 12 => {
                let sender = &senders[rng.below(SENDERS)];
                let nonce = world.nonce(sender.address) + 1;
                let theirs = world.transfer(sender, nonce, sink.address, 3);
                world.confirm(&theirs).expect("another node's block");
                let kept = world.ledger.clone();
                pool.clean_up(&mut world.pool_ctx()).expect("a clean-up");
                assert_eq!(
                    world.ledger, kept,
                    "{note}: a clean-up leaves the ledger as it was"
                );
            }
            // A restart.
            _ => {
                let before = (held_ids(&pool, &world), queues(&pool, &world, &senders));
                drop(pool);
                pool = pool_in(&dir, tune);
                let kept = world.ledger.clone();
                pool.restore(&mut world.pool_ctx()).expect("restore");
                assert_eq!(
                    world.ledger, kept,
                    "{note}: a restore leaves the ledger as it was"
                );
                let after = (held_ids(&pool, &world), queues(&pool, &world, &senders));
                assert_eq!(before, after, "{note}: a restarted pool holds what it held");
            }
        }
        check(&pool, &world, &dir, &senders, &note);
    }
    // Whatever is left collates into a block that applies, and a clean-up of the result is empty.
    let collated = pool
        .collate(&mut world.pool_ctx(), &[])
        .expect("a collation");
    for bytes in &collated.candidates {
        world
            .confirm(&decode(&world, bytes))
            .expect("the last block applies");
    }
    let forged: Vec<TransactionId> = collated
        .candidates
        .iter()
        .map(|bytes| decode(&world, bytes).id())
        .collect();
    pool.remove_forged(&forged, &mut world.pool_ctx())
        .expect("remove forged");
    check(
        &pool,
        &world,
        &dir,
        &senders,
        &format!("seed {seed}, the end"),
    );
    let swept = pool.clean_up(&mut world.pool_ctx()).expect("a clean-up");
    assert!(
        swept.removed.is_empty(),
        "seed {seed}: nothing is left to sweep"
    );
}

#[test]
fn random_runs_keep_the_pool_and_its_storage_in_step() {
    for seed in 1..=4 {
        run(seed);
    }
}
