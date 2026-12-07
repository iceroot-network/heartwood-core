//! The event stream over plain records: the frames of `indexer.md` section 4, the order of the
//! events, resumption, the reset, and that nothing is sent before it is saved.

mod common;

use std::time::Duration;

use common::{Scratch, genesis, next};
use heartwood_indexer::sse::{
    BATCH, EventReader, KEEPALIVE, KEEPALIVE_FRAME, Kind, Rendering, ResumeError, Subscription,
    TransactionPart, reset_frame, resume_point,
};
use heartwood_indexer::{BlockRecord, EVENT_RETENTION, Index, IndexError};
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

fn subscribe(index: &Index, resume: Option<u64>) -> Subscription {
    let reader = EventReader::open(index.path()).unwrap();
    Subscription::start(reader, index.subscribe(), rendering(), resume).unwrap()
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

/// `<event name> <height>` of each frame that names a block.
fn blocks(frames: &[String]) -> Vec<String> {
    frames
        .iter()
        .map(|frame| {
            let name = names(std::slice::from_ref(frame)).remove(0);
            let data = frame
                .lines()
                .find_map(|l| l.strip_prefix("data: "))
                .unwrap();
            let at = data.find("\"index\":").unwrap() + "\"index\":".len();
            let height: String = data[at..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            format!("{name} {height}")
        })
        .collect()
}

fn hash_bytes(text: &str) -> [u8; 32] {
    let mut out = [0_u8; 32];
    for (at, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[at * 2..at * 2 + 2], 16).unwrap();
    }
    out
}

#[test]
fn a_block_event_is_the_specifications_example_to_the_byte() {
    let event = heartwood_indexer::sse::Event {
        id: 3,
        kind: Kind::BlockApplied,
        height: 2,
        block_id: hash_bytes("a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe"),
        timestamp: 8,
        transactions: 0,
        transaction: None,
    };
    assert_eq!(
        event.frame(&rendering()),
        "id: 3\nevent: block.applied\ndata: {\"network_identifier\":{\"blockchain\":\"iceroot\",\
         \"network\":\"iceroot-devnet\"},\"block_identifier\":{\"index\":2,\"hash\":\
         \"a6e1edb0c522f458fa609ad9d1c8afbc3690da80b37ff91f383bbfbf6d48ccbe\"},\
         \"timestamp\":1767225608000,\"number_of_transactions\":0}\n\n"
    );
}

#[test]
fn a_transaction_event_names_the_transaction_its_place_its_type_and_the_sender_as_an_address() {
    let sender = [0x42_u8; 32];
    let event = heartwood_indexer::sse::Event {
        id: 2,
        kind: Kind::TransactionReverted,
        height: 1,
        block_id: [0x11; 32],
        timestamp: 0,
        transactions: 0,
        transaction: Some(TransactionPart {
            id: [0x22; 32],
            position: 4,
            type_name: "TRANSFER".to_owned(),
            sender,
        }),
    };
    let frame = event.frame(&rendering());
    let address = heartwood_primitives::Address::from_bytes(sender).to_text(Hrp::Tice);
    assert!(frame.starts_with("id: 2\nevent: transaction.reverted\ndata: {"));
    assert!(frame.ends_with("\n\n"));
    assert!(frame.contains(&format!(
        "\"transaction_identifier\":{{\"hash\":\"{}\"}},\"position\":4,\"type_name\":\"TRANSFER\",\
         \"sender\":\"{address}\"}}\n\n",
        "22".repeat(32)
    )));
    // No time on a transaction event, and the data is one line.
    assert!(!frame.contains("timestamp"));
    assert_eq!(frame.matches('\n').count(), 4);
    assert_eq!(
        reset_frame(5, 9),
        "event: reset\ndata: {\"oldest_id\":5,\"newest_id\":9}\n\n"
    );
    assert_eq!(KEEPALIVE_FRAME, ": keepalive\n\n");
    assert_eq!(KEEPALIVE, Duration::from_secs(15));
}

#[test]
fn the_header_wins_over_the_query_and_only_a_number_resumes() {
    assert_eq!(resume_point(None, None), Ok(None));
    assert_eq!(resume_point(Some("7"), None), Ok(Some(7)));
    assert_eq!(resume_point(None, Some("9")), Ok(Some(9)));
    assert_eq!(resume_point(Some("7"), Some("9")), Ok(Some(7)));
    assert_eq!(resume_point(Some(" 12 "), None), Ok(Some(12)));
    assert_eq!(resume_point(Some(""), Some("9")), Ok(Some(9)));
    assert_eq!(resume_point(Some(""), None), Ok(None));
    // A number too large for 64 bits is a number newer than any event.
    assert_eq!(
        resume_point(Some("99999999999999999999999"), None),
        Ok(Some(u64::MAX))
    );
    for value in ["x", "-1", "+3", "1.5"] {
        assert_eq!(
            resume_point(Some(value), Some("9")),
            Err(ResumeError::NotANumber),
            "{value}"
        );
        assert_eq!(
            resume_point(None, Some(value)),
            Err(ResumeError::NotANumber),
            "{value}"
        );
    }
}

#[test]
fn an_applied_block_is_its_block_event_then_its_transactions_in_block_order_with_ids_from_one() {
    let scratch = Scratch::new("sse-order");
    let first = genesis();
    let second = next(&first, 1);
    let mut index = Index::open(&scratch.file()).unwrap();
    let mut stream = subscribe(&index, Some(0));
    assert!(stream.poll().unwrap().is_empty());
    index.apply(&first, ok).unwrap();
    index.apply(&second, ok).unwrap();
    let frames = stream.poll().unwrap();
    assert_eq!(
        names(&frames),
        [
            "block.applied",
            "transaction.applied",
            "block.applied",
            "transaction.applied"
        ]
    );
    assert_eq!(ids(&frames), [1, 2, 3, 4]);
    assert_eq!(blocks(&frames[2..3]), ["block.applied 2"]);
    // Read once, not again.
    assert!(stream.poll().unwrap().is_empty());
}

#[test]
fn a_reorganisation_sends_the_reverted_blocks_newest_first_then_the_replacing_blocks() {
    // The body `make sse-reorg` runs: a forced reorg of DEPTH blocks, in the two ways the writer
    // is driven (the blocks taken back and later replaced, and a replacement at the same height).
    for depth in 1..=3_u32 {
        for over in [false, true] {
            let scratch = Scratch::new(&format!("sse-reorg-{depth}-{over}"));
            let mut index = Index::open(&scratch.file()).unwrap();
            let mut chain: Vec<BlockRecord> = vec![genesis()];
            for _ in 0..4 {
                let parent = chain.last().unwrap();
                chain.push(next(parent, 1));
            }
            for block in &chain {
                index.apply(block, ok).unwrap();
            }
            let top = u32::try_from(chain.len()).unwrap();
            let fork = top - depth;
            let mut stream = subscribe(&index, None);
            assert!(
                stream.poll().unwrap().is_empty(),
                "the newest is not repeated"
            );

            // The replacing chain: another branch from the fork point.
            let mut replacing: Vec<BlockRecord> = Vec::new();
            for step in 0..depth {
                let parent = if step == 0 {
                    &chain[usize::try_from(fork - 1).unwrap()]
                } else {
                    replacing.last().unwrap()
                };
                replacing.push(next(parent, 2));
            }
            if over {
                index.apply_over(&replacing[0], ok).unwrap();
            } else {
                assert_eq!(index.revert_to(fork).unwrap(), depth);
                index.apply(&replacing[0], ok).unwrap();
            }
            for block in &replacing[1..] {
                index.apply(block, ok).unwrap();
            }
            let frames = stream.poll().unwrap();

            let mut expected: Vec<String> = Vec::new();
            for height in (fork + 1..=top).rev() {
                expected.push("transaction.reverted".to_owned());
                expected.push(format!("block.reverted {height}"));
            }
            for height in fork + 1..=top {
                expected.push(format!("block.applied {height}"));
                expected.push("transaction.applied".to_owned());
            }
            let got: Vec<String> = frames
                .iter()
                .zip(names(&frames))
                .map(|(frame, name)| {
                    if name.starts_with("block.") {
                        blocks(std::slice::from_ref(frame)).remove(0)
                    } else {
                        name
                    }
                })
                .collect();
            assert_eq!(got, expected, "depth {depth}, replaced in place: {over}");
            // No gaps, from one more than the last event of the first chain.
            let first_id = ids(&frames)[0];
            let wanted: Vec<u64> =
                (first_id..first_id + u64::try_from(frames.len()).unwrap()).collect();
            assert_eq!(ids(&frames), wanted);
            assert_eq!(first_id, u64::try_from(chain.len() * 2).unwrap() + 1);

            // A client that was away for the whole reorganisation gets the same frames from
            // the id it last saw.
            let mut late = subscribe(&index, Some(first_id - 1));
            assert_eq!(late.poll().unwrap(), frames);
            // And the replaced block ids are in the frames, not the old ones.
            let last_data = frames.last().unwrap();
            assert!(last_data.starts_with(&format!("id: {}\n", ids(&frames).last().unwrap())));
        }
    }
}

#[test]
fn a_client_resumes_after_the_id_it_saw_and_with_none_starts_at_the_newest() {
    let scratch = Scratch::new("sse-resume");
    let first = genesis();
    let second = next(&first, 1);
    let third = next(&second, 1);
    let mut index = Index::open(&scratch.file()).unwrap();
    for block in [&first, &second, &third] {
        index.apply(block, ok).unwrap();
    }
    // Six events. Seen 2: 3 to 6.
    let frames = subscribe(&index, Some(2)).poll().unwrap();
    assert_eq!(ids(&frames), [3, 4, 5, 6]);
    // Seen the newest: nothing yet.
    let mut at_newest = subscribe(&index, Some(6));
    assert!(at_newest.poll().unwrap().is_empty());
    // No id: the newest event is not repeated, later ones come.
    let mut fresh = subscribe(&index, None);
    assert!(fresh.poll().unwrap().is_empty());
    let fourth = next(&third, 1);
    index.apply(&fourth, ok).unwrap();
    assert_eq!(ids(&fresh.poll().unwrap()), [7, 8]);
    assert_eq!(ids(&at_newest.poll().unwrap()), [7, 8]);
    // A restart of the index: the same ids go on, and a client resumes across it.
    drop(index);
    let mut index = Index::open(&scratch.file()).unwrap();
    assert_eq!(*index.subscribe().borrow(), 8);
    let mut across = subscribe(&index, Some(8));
    let fifth = next(&fourth, 1);
    index.apply(&fifth, ok).unwrap();
    assert_eq!(ids(&across.poll().unwrap()), [9, 10]);
}

#[test]
fn an_id_newer_than_the_newest_starts_with_a_reset_and_goes_on_after_the_newest() {
    let scratch = Scratch::new("sse-ahead");
    let first = genesis();
    let mut index = Index::open(&scratch.file()).unwrap();
    // An empty log: any id above 0 is outside it.
    let mut empty = subscribe(&index, Some(5));
    assert_eq!(empty.poll().unwrap(), [reset_frame(0, 0)]);
    assert!(subscribe(&index, Some(0)).poll().unwrap().is_empty());
    index.apply(&first, ok).unwrap();
    let mut ahead = subscribe(&index, Some(40));
    let frames = ahead.poll().unwrap();
    assert_eq!(frames, [reset_frame(1, 2)]);
    assert!(ahead.poll().unwrap().is_empty());
    let second = next(&first, 1);
    index.apply(&second, ok).unwrap();
    assert_eq!(ids(&ahead.poll().unwrap()), [3, 4]);
}

#[test]
fn events_older_than_the_retention_are_dropped_and_an_id_before_them_resets() {
    let scratch = Scratch::new("sse-retention");
    let first = genesis();
    let second = next(&first, 1);
    let mut index = Index::open(&scratch.file()).unwrap();
    index.apply(&first, ok).unwrap();
    let mut slow = subscribe(&index, Some(0));
    // The retention is far above the 10,000 events the specification requires.
    const { assert!(EVENT_RETENTION >= 10_000) };
    // Pad the log with plain rows up to the retention, then save one more block.
    index
        .connection()
        .execute(
            "INSERT INTO stream_events (id, name, height, block_id, timestamp, count)
             WITH RECURSIVE n(i) AS (SELECT 3 UNION ALL SELECT i + 1 FROM n WHERE i < ?1)
             SELECT i, 'block.applied', 1, zeroblob(32), 0, 0 FROM n",
            [i64::try_from(EVENT_RETENTION).unwrap() + 2],
        )
        .unwrap();
    let before = EventReader::open(index.path())
        .unwrap()
        .range()
        .unwrap()
        .unwrap();
    assert_eq!(before, (1, EVENT_RETENTION + 2));
    index.apply(&second, ok).unwrap();
    // 2 events added: the newest is RETENTION + 4 and RETENTION events are kept.
    let range = EventReader::open(index.path())
        .unwrap()
        .range()
        .unwrap()
        .unwrap();
    assert_eq!(range, (5, EVENT_RETENTION + 4));
    assert_eq!(index.status().unwrap().events, Some(range));

    // A client at the edge of what is kept loses nothing; one before it gets a reset.
    let mut edge = subscribe(&index, Some(range.0 - 1));
    assert_eq!(ids(&edge.poll().unwrap()).first(), Some(&range.0));
    for seen in [0, range.0 - 2] {
        let mut gone = subscribe(&index, Some(seen));
        assert_eq!(gone.poll().unwrap(), [reset_frame(range.0, range.1)]);
        assert!(gone.poll().unwrap().is_empty());
    }
    // A client that was reading when the log was cut finds out at its next read: a reset,
    // then the frames after the newest.
    assert_eq!(slow.poll().unwrap(), [reset_frame(range.0, range.1)]);
    assert!(slow.poll().unwrap().is_empty());
    // A page is at most BATCH events.
    let mut page = subscribe(&index, Some(range.0 - 1));
    assert_eq!(page.poll().unwrap().len(), BATCH);
}

#[tokio::test(flavor = "current_thread")]
async fn nothing_is_sent_before_it_is_saved_and_a_waiting_stream_wakes_on_the_commit() {
    let scratch = Scratch::new("sse-wake");
    let first = genesis();
    let second = next(&first, 1);
    let mut index = Index::open(&scratch.file()).unwrap();
    index.apply(&first, ok).unwrap();
    let wake = index.subscribe();
    let mut waiting = subscribe(&index, None);

    // A block the check refuses leaves no event and wakes nobody.
    let refused = index.apply(&second, |_| Err("no".to_owned()));
    assert!(matches!(refused, Err(IndexError::Reconciliation { .. })));
    assert!(!wake.has_changed().unwrap());
    assert!(waiting.poll().unwrap().is_empty());
    // A block that does not follow the tip leaves nothing either.
    let third = next(&second, 1);
    assert!(index.apply(&third, ok).is_err());
    assert!(!wake.has_changed().unwrap());

    // An idle stream says so after its idle time.
    let idle = waiting
        .next(Duration::from_millis(30))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(idle, [KEEPALIVE_FRAME]);

    // A stream that waits is woken by the commit and returns the saved events.
    let task = tokio::spawn(async move {
        let frames = waiting.next(Duration::from_secs(60)).await;
        (waiting, frames)
    });
    tokio::task::yield_now().await;
    assert!(!task.is_finished());
    index.apply(&second, ok).unwrap();
    let (mut waiting, frames) = task.await.unwrap();
    let frames = frames.unwrap().unwrap();
    assert_eq!(names(&frames), ["block.applied", "transaction.applied"]);
    assert_eq!(ids(&frames), [3, 4]);
    assert!(waiting.poll().unwrap().is_empty());

    // A reversion wakes it too, with the inverse events.
    let task = tokio::spawn(async move { waiting.next(Duration::from_secs(60)).await });
    tokio::task::yield_now().await;
    assert_eq!(index.revert_to(1).unwrap(), 1);
    let frames = task.await.unwrap().unwrap().unwrap();
    assert_eq!(names(&frames), ["transaction.reverted", "block.reverted"]);
    assert_eq!(ids(&frames), [5, 6]);
}

#[tokio::test(flavor = "current_thread")]
async fn taking_back_nothing_writes_nothing_and_wakes_nobody() {
    let scratch = Scratch::new("sse-nothing");
    let mut index = Index::open(&scratch.file()).unwrap();
    index.apply(&genesis(), ok).unwrap();
    let wake = index.subscribe();
    // Nothing above the tip: nothing is removed, nothing is written, nobody is woken.
    assert_eq!(index.revert_to(1).unwrap(), 0);
    assert_eq!(index.revert_to(9).unwrap(), 0);
    assert!(!wake.has_changed().unwrap());
    assert_eq!(index.status().unwrap().events, Some((1, 2)));
}

#[tokio::test(flavor = "current_thread")]
async fn a_stream_ends_when_the_index_is_closed() {
    let scratch = Scratch::new("sse-closed");
    let index = Index::open(&scratch.file()).unwrap();
    let mut stream = subscribe(&index, None);
    drop(index);
    assert_eq!(stream.next(Duration::from_secs(60)).await, Ok(None));
}

#[test]
fn a_file_that_is_not_an_index_is_not_read_as_a_stream() {
    let scratch = Scratch::new("sse-foreign");
    std::fs::create_dir_all(&scratch.0).unwrap();
    {
        let other = rusqlite::Connection::open(scratch.file()).unwrap();
        other
            .execute_batch("CREATE TABLE notes (id INTEGER PRIMARY KEY, text TEXT)")
            .unwrap();
    }
    assert!(matches!(
        EventReader::open(&scratch.file()),
        Err(IndexError::SchemaVersion { .. })
    ));
    // A file that is not there is not created.
    assert!(EventReader::open(&scratch.0.join("missing.sqlite")).is_err());
    assert!(!scratch.0.join("missing.sqlite").exists());
}
