//! The stream epoch of `indexer.md` section 4: one value for each index file, the same across
//! restarts, another for a file built again from the same chain; a request that names it gets a
//! `hello`, and another epoch than the file's gets a `reset`. Every epoch used here was issued by a
//! real file; a request without `epoch` is served as before.

mod common;

use common::{Scratch, genesis, next};
use heartwood_indexer::sse::{
    EpochError, EpochRequest, EventReader, Rendering, Subscription, epoch_request, epoch_text,
    hello_frame, reset_frame,
};
use heartwood_indexer::{BlockRecord, EVENT_RETENTION, Index};
use heartwood_primitives::Hrp;

fn ok(_: &[heartwood_indexer::Balance]) -> Result<(), String> {
    Ok(())
}

fn rendering() -> Rendering {
    Rendering {
        network: "iceroot-devnet".to_owned(),
        epoch_seconds: 1_767_225_600,
        hrp: Hrp::Tice,
    }
}

fn subscribe(index: &Index, resume: Option<u64>, epoch: EpochRequest) -> Subscription {
    let reader = EventReader::open(index.path()).unwrap();
    Subscription::start_with_epoch(reader, index.subscribe(), rendering(), resume, epoch).unwrap()
}

/// `id: <n>` of each frame that has one.
fn ids(frames: &[String]) -> Vec<u64> {
    frames
        .iter()
        .filter_map(|frame| {
            frame
                .lines()
                .find_map(|line| line.strip_prefix("id: "))
                .map(|id| id.parse().unwrap())
        })
        .collect()
}

/// `event: <name>` of each frame.
fn names(frames: &[String]) -> Vec<String> {
    frames
        .iter()
        .map(|frame| {
            frame
                .lines()
                .find_map(|line| line.strip_prefix("event: "))
                .unwrap()
                .to_owned()
        })
        .collect()
}

/// The same chain of `count` blocks (the genesis block and its successors), in a new file.
fn built(scratch: &Scratch, count: u32) -> (Index, Vec<BlockRecord>) {
    let mut index = Index::open(&scratch.file()).unwrap();
    let mut chain = vec![genesis()];
    for _ in 1..count {
        let block = next(chain.last().unwrap(), 1);
        chain.push(block);
    }
    for block in &chain {
        index.apply(block, ok).unwrap();
    }
    (index, chain)
}

#[test]
fn the_epoch_parameter_is_empty_or_sixteen_hexadecimal_digits() {
    assert_eq!(epoch_request(None), Ok(EpochRequest::Absent));
    assert_eq!(epoch_request(Some("")), Ok(EpochRequest::Unknown));
    assert_eq!(
        epoch_request(Some("00000000000000ff")),
        Ok(EpochRequest::Named(255))
    );
    assert_eq!(
        epoch_request(Some("a1b2c3d4e5f60718")),
        Ok(EpochRequest::Named(0xa1b2_c3d4_e5f6_0718))
    );
    // Lowercase only, as written; no trimming.
    assert_eq!(
        epoch_request(Some("A1B2C3D4E5F60718")),
        Err(EpochError::NotHex)
    );
    assert_eq!(
        epoch_request(Some(" 0123456789abcde")),
        Err(EpochError::NotHex)
    );
    // Plain values and the verdicts of the rule: not hexadecimal, then not 16 digits.
    assert_eq!(epoch_request(Some("not-hex")), Err(EpochError::NotHex));
    assert_eq!(
        epoch_request(Some("12345678901234gg")),
        Err(EpochError::NotHex)
    );
    assert_eq!(epoch_request(Some("1234")), Err(EpochError::Length));
    assert_eq!(
        epoch_request(Some("00000000000000000")),
        Err(EpochError::Length)
    );
    assert_eq!(epoch_text(255), "00000000000000ff");
    assert_eq!(
        hello_frame(255, 1, 9),
        "event: hello\ndata: {\"epoch\":\"00000000000000ff\",\"oldest_id\":1,\"newest_id\":9}\n\n"
    );
}

#[test]
fn a_file_keeps_its_epoch_across_restarts_and_another_file_has_another() {
    let (one, two) = (Scratch::new("epoch-a"), Scratch::new("epoch-b"));
    let (first, _) = built(&one, 3);
    let epoch = first.stream_epoch().unwrap();
    // The reader of the stream sees the same value.
    assert_eq!(
        EventReader::open(first.path()).unwrap().epoch().unwrap(),
        epoch
    );
    drop(first);
    let again = Index::open(&one.file()).unwrap();
    assert_eq!(again.stream_epoch().unwrap(), epoch);
    // A second file of the same chain, built by the same builders, has another epoch.
    let (second, _) = built(&two, 3);
    assert_ne!(second.stream_epoch().unwrap(), epoch);
    assert_eq!(
        again.count("stream_events").unwrap(),
        second.count("stream_events").unwrap()
    );
}

#[test]
fn a_file_without_an_epoch_gets_one_when_it_is_opened_and_keeps_it() {
    let scratch = Scratch::new("epoch-old");
    let (index, _) = built(&scratch, 2);
    let path = index.path().to_path_buf();
    drop(index);
    // A file made before the epoch was specified holds no such key.
    let raw = rusqlite::Connection::open(&path).unwrap();
    raw.execute("DELETE FROM meta WHERE key = 'stream_epoch'", [])
        .unwrap();
    drop(raw);
    let index = Index::open(&path).unwrap();
    let epoch = index.stream_epoch().unwrap();
    drop(index);
    assert_eq!(Index::open(&path).unwrap().stream_epoch().unwrap(), epoch);
}

#[test]
fn a_request_without_epoch_is_served_as_before_with_no_hello() {
    let scratch = Scratch::new("epoch-absent");
    let (index, _) = built(&scratch, 3);
    let plain = subscribe(&index, Some(2), EpochRequest::Absent)
        .poll()
        .unwrap();
    assert_eq!(ids(&plain), [3, 4, 5, 6]);
    assert!(!names(&plain).contains(&"hello".to_owned()));
    let reader = EventReader::open(index.path()).unwrap();
    let old = Subscription::start(reader, index.subscribe(), rendering(), Some(2))
        .unwrap()
        .poll()
        .unwrap();
    assert_eq!(plain, old);
    // No id: nothing before the next event, as before.
    assert!(
        subscribe(&index, None, EpochRequest::Absent)
            .poll()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn an_empty_or_current_epoch_gets_a_hello_and_resumes_exactly_across_a_restart() {
    let scratch = Scratch::new("epoch-restart");
    let (mut index, chain) = built(&scratch, 3);
    let epoch = index.stream_epoch().unwrap();
    // Six events; a client that has seen 4 and holds the epoch.
    let hello = hello_frame(epoch, 1, 6);
    let frames = subscribe(&index, Some(4), EpochRequest::Named(epoch))
        .poll()
        .unwrap();
    assert_eq!(frames.first(), Some(&hello));
    assert_eq!(ids(&frames), [5, 6]);
    assert_eq!(names(&frames)[0], "hello");
    // A client that holds no epoch yet gets the same.
    let unknown = subscribe(&index, Some(4), EpochRequest::Unknown)
        .poll()
        .unwrap();
    assert_eq!(unknown, frames);
    // With no id the newest event is not repeated: the hello alone, then silence.
    let mut fresh = subscribe(&index, None, EpochRequest::Named(epoch));
    assert_eq!(fresh.poll().unwrap(), std::slice::from_ref(&hello));
    assert!(fresh.poll().unwrap().is_empty());
    // A restart of the same file: the epoch is the same and the client resumes exactly.
    drop(index);
    index = Index::open(&scratch.file()).unwrap();
    assert_eq!(index.stream_epoch().unwrap(), epoch);
    let mut across = subscribe(&index, Some(6), EpochRequest::Named(epoch));
    assert_eq!(across.poll().unwrap(), [hello]);
    index.apply(&next(chain.last().unwrap(), 1), ok).unwrap();
    assert_eq!(ids(&across.poll().unwrap()), [7, 8]);
}

#[test]
fn a_rebuilt_file_resets_a_client_that_holds_the_old_epoch_and_goes_on_from_the_newest() {
    let (one, two) = (
        Scratch::new("epoch-old-file"),
        Scratch::new("epoch-new-file"),
    );
    let (old, _) = built(&one, 3);
    let old_epoch = old.stream_epoch().unwrap();
    drop(old);
    // The file is deleted and built again from the same chain by the same builders.
    drop(one);
    let (mut rebuilt, chain) = built(&two, 4);
    let epoch = rebuilt.stream_epoch().unwrap();
    assert_ne!(epoch, old_epoch);
    // The client saw event 6 of the old file; in the new file 6 names another event.
    let mut stale = subscribe(&rebuilt, Some(6), EpochRequest::Named(old_epoch));
    assert_eq!(
        stale.poll().unwrap(),
        [hello_frame(epoch, 1, 8), reset_frame(1, 8)]
    );
    assert!(stale.poll().unwrap().is_empty());
    // No event is replayed; the stream goes on with the next block, ids without a gap.
    rebuilt.apply(&next(chain.last().unwrap(), 1), ok).unwrap();
    assert_eq!(ids(&stale.poll().unwrap()), [9, 10]);
    // The old epoch resets whatever the id: none, zero, or one inside the new file's range.
    for resume in [None, Some(0), Some(3), Some(8)] {
        let frames = subscribe(&rebuilt, resume, EpochRequest::Named(old_epoch))
            .poll()
            .unwrap();
        assert_eq!(names(&frames), ["hello", "reset"], "resume {resume:?}");
    }
    // A client that holds the new epoch is not reset.
    let held = subscribe(&rebuilt, Some(8), EpochRequest::Named(epoch))
        .poll()
        .unwrap();
    assert_eq!(
        names(&held),
        ["hello", "block.applied", "transaction.applied"]
    );
}

#[test]
fn a_client_whose_events_are_cut_while_it_reads_gets_its_hello_and_one_reset() {
    let scratch = Scratch::new("epoch-cut");
    let first = genesis();
    let second = next(&first, 1);
    let mut index = Index::open(&scratch.file()).unwrap();
    index.apply(&first, ok).unwrap();
    let epoch = index.stream_epoch().unwrap();
    // The client resumes from the start of the log; nothing is read yet.
    let mut slow = subscribe(&index, Some(0), EpochRequest::Named(epoch));
    // Pad the log with plain rows up to the retention, then save one more block: the first events
    // are cut.
    index
        .connection()
        .execute(
            "INSERT INTO stream_events (id, name, height, block_id, timestamp, count)
             WITH RECURSIVE n(i) AS (SELECT 3 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
             SELECT i, 'block.applied', 1, zeroblob(32), 0, 0 FROM n",
            [i64::try_from(EVENT_RETENTION).unwrap() + 2],
        )
        .unwrap();
    index.apply(&second, ok).unwrap();
    let (oldest, newest) = (5, EVENT_RETENTION + 4);
    assert_eq!(
        slow.poll().unwrap(),
        [hello_frame(epoch, 1, 2), reset_frame(oldest, newest)]
    );
    assert!(slow.poll().unwrap().is_empty());
}
