//! Crash: a writer killed while a chunk is open leaves the committed chunks and none of the open
//! one. The writer is a child process (this test binary run again, as the one test
//! `crash_writer_child`); the test kills that child, by its recorded process id, with SIGKILL, so
//! that nothing closes the store, checkpoints its log or rolls anything back.

mod common;

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use common::{Scratch, account_write, b32, block, heights};
use heartwood_database::{ChainRead, ChainWrite, Database, DatabaseError, Settings};

const ROLE: &str = "HEARTWOOD_DATABASE_CRASH_CHILD";
const COMMITTED_BLOCKS: u32 = 6;

/// The child's work: commit one chunk, then write a second and wait to be killed. When the
/// variable is not set (an ordinary test run) this test does nothing.
#[test]
fn crash_writer_child() {
    let Ok(dir) = std::env::var(ROLE) else { return };
    let dir = Path::new(&dir);
    let mut database = Database::open(&Settings::in_data_dir(dir)).expect("open");
    let mut chunk = database.begin().expect("a chunk");
    for height in 1..=COMMITTED_BLOCKS {
        chunk.put_block(&block(height, 2)).expect("a block");
    }
    chunk
        .put_state(&account_write(COMMITTED_BLOCKS, 0x21, 5))
        .expect("a state");
    chunk.commit().expect("committed");
    std::fs::write(dir.join("committed"), b"1").expect("a marker");
    // The second chunk is never committed.
    let mut open = database.begin().expect("a chunk");
    for height in COMMITTED_BLOCKS + 1..=COMMITTED_BLOCKS + 4 {
        open.put_block(&block(height, 3)).expect("a block");
    }
    open.put_state(&account_write(COMMITTED_BLOCKS + 4, 0x22, 6))
        .expect("a state");
    std::fs::write(dir.join("ready"), b"1").expect("a marker");
    // Bounded: a child whose parent has gone ends by itself.
    for _ in 0..1_200 {
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for(path: &Path) {
    // The store reads no clock and the lints forbid one here: a count of short sleeps (60 s).
    for _ in 0..3_000 {
        if path.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("the writer did not get as far as {}", path.display());
}

#[test]
fn a_writer_killed_with_a_chunk_open_leaves_the_committed_chunk_only() {
    let scratch = Scratch::new("crash-killed");
    std::fs::create_dir_all(&scratch.dir).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_writer_child", "--test-threads=1"])
        .env(ROLE, &scratch.dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for(&scratch.dir.join("ready"));
    child.kill().unwrap();
    child.wait().unwrap();
    // The log still holds the committed pages, and the file was never checkpointed by a close.
    let database = scratch.open();
    assert_eq!(
        heights(&database),
        (1..=COMMITTED_BLOCKS).collect::<Vec<_>>()
    );
    assert_eq!(
        database.state_records().unwrap().accounts,
        vec![(b32(0x21), vec![1, 0, 0x21])]
    );
    assert_eq!(
        database.last_block().unwrap(),
        Some(block(COMMITTED_BLOCKS, 2))
    );
    assert!(database.integrity().unwrap().is_ok());
}

#[test]
fn the_store_of_a_killed_writer_takes_the_next_blocks() {
    let scratch = Scratch::new("crash-continue");
    std::fs::create_dir_all(&scratch.dir).unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "crash_writer_child", "--test-threads=1"])
        .env(ROLE, &scratch.dir)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    wait_for(&scratch.dir.join("ready"));
    child.kill().unwrap();
    child.wait().unwrap();
    let mut database = scratch.open();
    let mut chunk = database.begin().unwrap();
    // The blocks the dead writer never committed are written again, and the chain goes on.
    for height in COMMITTED_BLOCKS + 1..=COMMITTED_BLOCKS + 3 {
        chunk.put_block(&block(height, 1)).unwrap();
    }
    chunk
        .put_state(&account_write(COMMITTED_BLOCKS + 3, 0x23, 9))
        .unwrap();
    chunk.commit().unwrap();
    drop(database);
    let database = scratch.open();
    assert_eq!(database.tip_height().unwrap(), Some(COMMITTED_BLOCKS + 3));
    assert_eq!(
        database.block_at(COMMITTED_BLOCKS + 2).unwrap(),
        Some(block(COMMITTED_BLOCKS + 2, 1))
    );
    assert!(database.integrity().unwrap().is_ok());
}

#[test]
fn a_second_writer_waits_for_the_first_and_then_gives_up() {
    // The store has one writer: a second process that wants to open it for writing while a chunk
    // is open fails with a typed error after the busy timeout, and corrupts nothing.
    let scratch = Scratch::new("crash-lock");
    let mut first = scratch.open();
    let chunk = first.begin().unwrap();
    let refused = Database::open(&scratch.settings());
    assert!(
        matches!(refused, Err(DatabaseError::Sqlite(_))),
        "{refused:?}"
    );
    drop(chunk);
    assert!(Database::open(&scratch.settings()).is_ok());
}
