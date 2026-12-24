//! The read-only readers: they see what the writer committed, never what it has not, cannot write,
//! keep one commit across a snapshot, and a pool of them is bounded. Synthetic rows only.

mod common;

use std::time::Duration;

use common::{Scratch, account_write, b32, block, fill};
use heartwood_database::{
    ChainRead, ChainWrite, Database, DatabaseError, Reader, ReaderPool, StateRead,
};

#[test]
fn schema_preflight_sees_committed_wal_frames_before_and_after_checkpoint() {
    let scratch = Scratch::new("reader-wal-version");
    let settings = scratch.settings();
    assert!(Reader::store_version(&settings).is_err());
    assert!(!settings.path.exists());
    drop(scratch.open());
    let writer = rusqlite::Connection::open(&settings.path).unwrap();
    writer
        .execute_batch("PRAGMA wal_autocheckpoint = 0; PRAGMA user_version = 27;")
        .unwrap();
    let header = || {
        let bytes = std::fs::read(&settings.path).unwrap();
        u32::from_be_bytes(bytes.get(60..64).unwrap().try_into().unwrap())
    };
    assert_eq!(header(), heartwood_database::SCHEMA_VERSION);
    assert_eq!(Reader::store_version(&settings).unwrap(), 27);
    writer
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")
        .unwrap();
    assert_eq!(header(), 27);
    assert_eq!(Reader::store_version(&settings).unwrap(), 27);
}

/// The files a first start leaves when it is stopped while SQLite writes the new file in its
/// rollback journal mode: the file, part written, and a hot journal. Only a connection that may
/// write rolls the journal back; the start's version check is read-only and must still read the
/// file, then and at every later start.
#[test]
fn the_version_check_reads_a_file_whose_first_write_was_interrupted() {
    let (source, scratch) = (
        Scratch::new("hot-journal-source"),
        Scratch::new("hot-journal"),
    );
    let (from, to) = (source.settings(), scratch.settings());
    let journal = |path: &std::path::Path| {
        let mut name = path.as_os_str().to_owned();
        name.push("-journal");
        std::path::PathBuf::from(name)
    };
    std::fs::create_dir_all(from.path.parent().unwrap()).unwrap();
    std::fs::create_dir_all(to.path.parent().unwrap()).unwrap();
    let writer = rusqlite::Connection::open(&from.path).unwrap();
    writer
        .execute_batch(
            "PRAGMA journal_mode = DELETE; PRAGMA cache_size = 1; PRAGMA user_version = 5;
             CREATE TABLE t (x BLOB); INSERT INTO t VALUES (zeroblob(9000));
             BEGIN; PRAGMA user_version = 9;
             INSERT INTO t SELECT zeroblob(9000) FROM t; INSERT INTO t SELECT zeroblob(9000) FROM t;
             INSERT INTO t SELECT zeroblob(9000) FROM t; INSERT INTO t SELECT zeroblob(9000) FROM t;",
        )
        .unwrap();
    // The process ends here: its files are what it leaves.
    std::fs::copy(&from.path, &to.path).unwrap();
    std::fs::copy(journal(&from.path), journal(&to.path)).unwrap();
    drop(writer);
    for start in ["the next start", "a start after it"] {
        assert_eq!(Reader::store_version(&to).expect(start), 5, "{start}");
    }
    assert!(!journal(&to.path).exists(), "the journal was rolled back");
}

#[test]
fn a_reader_cannot_open_a_file_that_does_not_exist_and_creates_nothing() {
    let scratch = Scratch::new("reader-missing");
    let error = Reader::open(&scratch.settings()).unwrap_err();
    assert!(matches!(error, DatabaseError::Sqlite(_)), "{error}");
    assert!(!scratch.settings().path.exists());
}

#[test]
fn a_reader_sees_committed_rows_and_not_a_chunk_that_is_still_open() {
    let scratch = Scratch::new("reader-committed");
    let mut database = scratch.open();
    fill(&mut database, 3);
    let reader = Reader::open(&scratch.settings()).unwrap();
    assert_eq!(reader.tip_height().unwrap(), Some(3));
    {
        let mut chunk = database.begin().unwrap();
        chunk.put_block(&block(4, 1)).unwrap();
        // The chunk's own rows are not committed yet.
        assert_eq!(reader.tip_height().unwrap(), Some(3));
        chunk.commit().unwrap();
    }
    assert_eq!(reader.tip_height().unwrap(), Some(4));
    assert_eq!(
        reader.block_at(2).unwrap().unwrap().block.height,
        database.block_at(2).unwrap().unwrap().block.height
    );
}

#[test]
fn a_snapshot_keeps_one_commit_while_the_writer_goes_on() {
    let scratch = Scratch::new("reader-snapshot");
    let mut database = scratch.open();
    fill(&mut database, 2);
    {
        let mut chunk = database.begin().unwrap();
        chunk.put_state(&account_write(2, 0x21, 12)).unwrap();
        chunk.commit().unwrap();
    }
    let mut reader = Reader::open(&scratch.settings()).unwrap();
    let snapshot = reader.snapshot().unwrap();
    assert_eq!(snapshot.state_tip().unwrap().unwrap().0, 2);
    {
        let mut chunk = database.begin().unwrap();
        chunk.put_block(&block(3, 0)).unwrap();
        chunk.put_state(&account_write(3, 0x22, 5)).unwrap();
        chunk.commit().unwrap();
    }
    // The snapshot still holds the commit it started on, for the tip and for the records.
    assert_eq!(snapshot.tip_height().unwrap(), Some(2));
    assert_eq!(snapshot.state_tip().unwrap().unwrap().0, 2);
    assert!(snapshot.account_record(&b32(0x21)).unwrap().is_some());
    assert!(snapshot.account_record(&b32(0x22)).unwrap().is_none());
    drop(snapshot);
    // A new snapshot sees the newer commit.
    let snapshot = reader.snapshot().unwrap();
    assert_eq!(snapshot.state_tip().unwrap().unwrap().0, 3);
    assert!(snapshot.account_record(&b32(0x22)).unwrap().is_some());
}

#[test]
fn the_point_reads_return_the_records_and_the_walk_visits_the_accounts_in_order() {
    let scratch = Scratch::new("reader-points");
    let mut database = scratch.open();
    fill(&mut database, 1);
    for (height, address) in [(1, 0x30_u8), (1, 0x10), (1, 0x20)] {
        let mut chunk = database.begin().unwrap();
        chunk.put_state(&account_write(height, address, 9)).unwrap();
        chunk.commit().unwrap();
    }
    let mut reader = Reader::open(&scratch.settings()).unwrap();
    let snapshot = reader.snapshot().unwrap();
    assert_eq!(
        snapshot.account_record(&b32(0x10)).unwrap(),
        Some(vec![1, 0, 0x10])
    );
    assert_eq!(snapshot.account_record(&b32(0x99)).unwrap(), None);
    assert_eq!(snapshot.name_record(b"nobody").unwrap(), None);
    assert_eq!(snapshot.supply_record().unwrap(), Some(vec![1, 0, 7]));
    let mut seen = Vec::new();
    snapshot
        .each_account(&mut |address, _| {
            seen.push(address[0]);
            true
        })
        .unwrap();
    assert_eq!(seen, [0x10, 0x20, 0x30]);
    // The walk ends when the visitor says so.
    let mut first = Vec::new();
    snapshot
        .each_account(&mut |address, _| {
            first.push(address[0]);
            false
        })
        .unwrap();
    assert_eq!(first, [0x10]);
}

#[test]
fn a_store_that_never_held_a_state_answers_nothing_for_the_state_reads() {
    let scratch = Scratch::new("reader-empty");
    drop(scratch.open());
    let reader = Reader::open(&scratch.settings()).unwrap();
    assert_eq!(reader.state_tip().unwrap(), None);
    assert_eq!(reader.supply_record().unwrap(), None);
    assert_eq!(reader.tip_height().unwrap(), None);
}

#[test]
fn a_pool_hands_out_its_readers_and_answers_busy_when_all_are_in_use() {
    let scratch = Scratch::new("reader-pool");
    let mut database: Database = scratch.open();
    fill(&mut database, 2);
    let pool = ReaderPool::open(&scratch.settings(), 2).unwrap();
    assert_eq!(pool.size(), 2);
    let tip = pool
        .with(Duration::from_millis(50), |reader| reader.tip_height())
        .unwrap();
    assert_eq!(tip, Some(2));
    // Two readers are in use inside the first read, so a third asker times out.
    let busy = pool.with(Duration::from_millis(50), |_first| {
        pool.with(Duration::from_millis(50), |_second| {
            pool.with(Duration::from_millis(20), |_third| Ok(()))
        })
    });
    assert_eq!(busy.unwrap_err(), DatabaseError::Busy);
    // The readers came back.
    assert!(
        pool.with(Duration::from_millis(50), |r| r.tip_height())
            .is_ok()
    );
}

#[test]
fn a_pool_serves_readers_on_many_threads_at_once() {
    let scratch = Scratch::new("reader-threads");
    let mut database = scratch.open();
    fill(&mut database, 5);
    let pool = std::sync::Arc::new(ReaderPool::open(&scratch.settings(), 3).unwrap());
    let workers: Vec<_> = (0..8)
        .map(|_| {
            let pool = std::sync::Arc::clone(&pool);
            std::thread::spawn(move || {
                for _ in 0..20 {
                    let tip = pool
                        .with(Duration::from_secs(5), |reader| reader.tip_height())
                        .unwrap();
                    assert_eq!(tip, Some(5));
                }
            })
        })
        .collect();
    for worker in workers {
        worker.join().unwrap();
    }
}

#[test]
fn a_reader_comes_back_to_the_pool_when_the_read_that_held_it_panics() {
    let scratch = Scratch::new("reader-panic");
    let mut database = scratch.open();
    fill(&mut database, 2);
    let pool = ReaderPool::open(&scratch.settings(), 1).unwrap();
    let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = pool.with(Duration::from_millis(50), |_reader| -> Result<(), _> {
            panic!("a read that fails badly");
        });
    }));
    assert!(panicked.is_err());
    // The one reader is back: the next read is not left waiting for it.
    let tip = pool
        .with(Duration::from_millis(50), |reader| reader.tip_height())
        .unwrap();
    assert_eq!(tip, Some(2));
}

#[test]
fn a_bare_reader_never_sees_a_block_without_its_transactions_while_a_rollback_commits() {
    let scratch = Scratch::new("reader-block-rows");
    let mut database = scratch.open();
    fill(&mut database, 4);
    let reader = Reader::open(&scratch.settings()).unwrap();
    let id = block(5, 2).block.id;
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = stop.clone();
    let writer = std::thread::spawn(move || {
        for _ in 0..400 {
            let mut chunk = database.begin().unwrap();
            chunk.put_block(&block(5, 2)).unwrap();
            chunk.commit().unwrap();
            let mut chunk = database.begin().unwrap();
            chunk.delete_blocks_above(4).unwrap();
            chunk.commit().unwrap();
        }
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    while !stop.load(std::sync::atomic::Ordering::SeqCst) {
        for result in [
            reader.block_at(5).map(|found| found.is_some()),
            reader.block_by_id(&id).map(|found| found.is_some()),
        ] {
            if let Err(error) = result {
                panic!("a reader saw half a block: {error}");
            }
        }
    }
    writer.join().unwrap();
}
