//! The write-ahead log stays bounded: the writer resets it when it is over its limit, never waits
//! for readers longer than its wait, and a snapshot that is open too long stops answering.
//! Synthetic rows only, in temporary directories.

// The tests read the wall clock to bound how long the writer waits and to age a snapshot.
#![allow(clippy::disallowed_types, clippy::indexing_slicing)]

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use common::{Scratch, account_write, block, fill};
use heartwood_database::{
    ChainRead, ChainWrite, Database, DatabaseError, LogPolicy, Reader, ReaderPool, SnapshotPolicy,
    StateRead,
};

/// A policy with a small limit, so that a few chunks pass it.
fn small(wait_ms: u64) -> LogPolicy {
    LogPolicy {
        limit_bytes: 64 * 1024,
        wait: Duration::from_millis(wait_ms),
        retry_after_chunks: 4,
    }
}

/// A snapshot policy of `max_age`, whose gate opens at the same small limit as the writer's.
fn capped(max_age: Duration) -> SnapshotPolicy {
    SnapshotPolicy {
        max_age,
        gate_log_bytes: 64 * 1024,
        gate_wait: Duration::from_millis(500),
    }
}

/// One chunk that changes a few pages: a block with transactions and an account.
fn commit_chunk(database: &mut Database, height: u32) {
    let mut chunk = database.begin().expect("a chunk");
    chunk.put_block(&block(height, 6)).expect("a block");
    chunk
        .put_state(&account_write(
            height,
            u8::try_from(height % 200).expect("small"),
            5,
        ))
        .expect("state");
    chunk.commit().expect("committed");
}

#[test]
fn the_writer_resets_a_log_that_passed_its_limit_when_no_reader_is_open() {
    let scratch = Scratch::new("wal-quiet");
    let mut database = Database::open_with(&scratch.settings(), small(50)).unwrap();
    let mut largest = 0;
    for height in 1..=400 {
        commit_chunk(&mut database, height);
        largest = largest.max(database.log_bytes());
    }
    // Without the pass the log reaches several megabytes (SQLite's own pass is at 41 MB).
    assert!(
        largest < 1024 * 1024,
        "the log reached {largest} bytes against a limit of 65,536"
    );
}

#[test]
fn a_reader_in_the_log_costs_the_writer_its_wait_and_no_more_and_the_pass_ends_when_it_leaves() {
    let scratch = Scratch::new("wal-held");
    let mut database = Database::open_with(&scratch.settings(), small(50)).unwrap();
    fill(&mut database, 2);
    let mut reader = Reader::open(&scratch.settings()).unwrap();
    let snapshot = reader.snapshot().unwrap();
    let mut slowest = Duration::ZERO;
    for height in 3..=300 {
        let started = Instant::now();
        commit_chunk(&mut database, height);
        slowest = slowest.max(started.elapsed());
    }
    assert!(
        slowest < Duration::from_millis(1500),
        "a chunk took {slowest:?} with a reader in the log"
    );
    assert!(
        database.log_bytes() > 64 * 1024,
        "the held reader keeps the log"
    );
    let held = database.checkpoint_log().unwrap();
    assert!(!held.completed, "a reader is still in the log");
    // The snapshot still reads its own commit.
    assert_eq!(snapshot.tip_height().unwrap(), Some(2));
    drop(snapshot);
    let done = database.checkpoint_log().unwrap();
    assert!(done.completed);
    assert!(done.bytes_before > 64 * 1024);
    assert_eq!(done.bytes_after, 0);
    assert_eq!(database.log_bytes(), 0);
}

#[test]
fn overlapping_snapshots_that_expire_let_the_log_be_reset() {
    let scratch = Scratch::new("wal-overlap");
    let mut database = Database::open_with(&scratch.settings(), small(40)).unwrap();
    fill(&mut database, 2);
    let max_age = Duration::from_millis(30);
    let stop = AtomicBool::new(false);
    let mut largest = 0;
    std::thread::scope(|scope| {
        // Two readers, half a period apart, each taking a snapshot as soon as its last one is let
        // go: at every moment at least one snapshot is open, as a steady stream of requests keeps
        // it. A snapshot is let go when it stops answering.
        for offset in [0_u64, 15] {
            let settings = scratch.settings();
            let stop = &stop;
            scope.spawn(move || {
                let mut reader = Reader::open_with(&settings, capped(max_age)).expect("a reader");
                std::thread::sleep(Duration::from_millis(offset));
                while !stop.load(Ordering::Relaxed) {
                    let snapshot = reader.snapshot().expect("a snapshot");
                    while snapshot.tip_height().is_ok() && !stop.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                }
            });
        }
        for height in 3..=400 {
            commit_chunk(&mut database, height);
            largest = largest.max(database.log_bytes());
            std::thread::sleep(Duration::from_millis(1));
        }
        stop.store(true, Ordering::Relaxed);
    });
    assert!(database.checkpoint_log().unwrap().completed);
    // Without a pass the log reaches 6 MiB and more over these chunks.
    assert!(largest < 3 * 1024 * 1024, "the log reached {largest} bytes");
}

#[test]
fn a_snapshot_past_its_cap_refuses_reads_and_stops_a_walk() {
    let scratch = Scratch::new("wal-cap");
    let mut database = scratch.open();
    for height in 1..=3 {
        commit_chunk(&mut database, height);
    }
    let mut reader =
        Reader::open_with(&scratch.settings(), capped(Duration::from_millis(60))).unwrap();
    let snapshot = reader.snapshot().unwrap();
    assert_eq!(snapshot.tip_height().unwrap(), Some(3));
    let mut seen = 0;
    snapshot
        .each_account(&mut |_, _| {
            seen += 1;
            true
        })
        .unwrap();
    assert!(seen > 0);
    // A walk whose visitor takes longer than the cap is cut at the next row.
    let mut rows = 0;
    let walk = snapshot.each_account(&mut |_, _| {
        rows += 1;
        std::thread::sleep(Duration::from_millis(80));
        true
    });
    assert_eq!(walk, Err(DatabaseError::Busy));
    assert_eq!(rows, 1);
    assert_eq!(snapshot.tip_height(), Err(DatabaseError::Busy));
    assert_eq!(snapshot.state_tip(), Err(DatabaseError::Busy));
    drop(snapshot);
    // The reader itself is fine: a new snapshot answers again.
    assert_eq!(reader.snapshot().unwrap().tip_height().unwrap(), Some(3));
}

#[test]
fn the_default_cap_leaves_a_pool_snapshot_reading() {
    let scratch = Scratch::new("wal-default");
    let mut database = scratch.open();
    fill(&mut database, 3);
    let pool = ReaderPool::open(&scratch.settings(), 2).unwrap();
    let tip = pool
        .with(Duration::from_secs(1), |reader| {
            reader.snapshot()?.tip_height()
        })
        .unwrap();
    assert_eq!(tip, Some(3));
}
