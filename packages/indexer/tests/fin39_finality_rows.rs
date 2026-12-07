//! The finality tables of the index and `block.finalized` (`indexer.md` 2.18 and section 4), at the
//! writer: plain records whose finality parts are plain values, as a block of a network that
//! enforces finality derives them. The heights become final once each, in height order, after the
//! applied events of the block that made them final, the genesis block's included; a revert takes
//! the rows back but never the events, and a branch that makes the tally reach the same heights
//! again sends nothing twice, nor does an index file opened again (a restart) that is given the
//! blocks it holds once more. A record without finality parts (every other network) leaves the
//! tables empty and sends no such event.

mod common;

use common::{Scratch, genesis, next};
use heartwood_indexer::finality::{FinalityParts, OpenedRound, PenaltyRow, SeatRow};
use heartwood_indexer::sse::{Event, EventReader, Kind};
use heartwood_indexer::{BlockRecord, Index};

fn parts(finalized: u32, opened: Option<OpenedRound>) -> Option<FinalityParts> {
    Some(FinalityParts {
        finalized,
        opened,
        penalties: Vec::new(),
    })
}

fn opened(round: u32, change: Option<([u8; 32], [u8; 32])>) -> OpenedRound {
    OpenedRound {
        round,
        sequence: round / 2,
        checked: change.is_some(),
        change,
        seats: vec![
            SeatRow {
                validator: [0x41; 32],
                ranking_rank: 1,
                vote_weight: 900,
            },
            SeatRow {
                validator: [0x42; 32],
                ranking_rank: 3,
                vote_weight: 500,
            },
        ],
    }
}

/// A chain of `count` blocks whose block at height `h` carries the finalized height `finalized(h)`
/// and opens a round at every third height.
fn chain(count: u32, branch: u8, finalized: impl Fn(u32) -> u32) -> Vec<BlockRecord> {
    let mut first = genesis();
    first.finality = parts(1, Some(opened(1, None)));
    let mut blocks = vec![first];
    while blocks.len() < usize::try_from(count).expect("a count") {
        let mut block = next(blocks.last().expect("a parent"), branch);
        let height = block.height;
        let round = (height.is_multiple_of(3))
            .then(|| opened(height / 3 + 1, Some(([0x41; 32], [0x43; 32]))));
        block.finality = parts(finalized(height), round);
        blocks.push(block);
    }
    blocks
}

fn events(scratch: &Scratch) -> Vec<Event> {
    EventReader::open(&scratch.file())
        .expect("a reader")
        .after(0, 10_000)
        .expect("the events")
}

fn finalized_heights(events: &[Event]) -> Vec<u32> {
    (events.iter())
        .filter(|event| event.kind == Kind::BlockFinalized)
        .map(|event| event.height)
        .collect()
}

/// A row of `finality_rounds` as read back: height, round, sequence, checked, election height and
/// the entering validator.
type RoundRowRead = (i64, i64, i64, i64, Option<i64>, Option<Vec<u8>>);

fn count(index: &Index, table: &str) -> u64 {
    index.count(table).expect("a count")
}

#[test]
fn block_finalized_is_sent_once_per_final_block_in_height_order_after_the_applied_events() {
    let scratch = Scratch::new("fin39-finalized-events");
    std::fs::create_dir_all(&scratch.0).unwrap();
    let mut index = Index::open(&scratch.file()).unwrap();
    // The tally reaches 1, 1, 1, 3, 3, 6: an advance by several heights names each of them.
    let finalized = |height: u32| match height {
        0..=3 => 1,
        4 | 5 => 3,
        _ => 6,
    };
    let blocks = chain(7, 0, finalized);
    for block in &blocks {
        index.apply(block, |_| Ok(())).unwrap();
    }
    let all = events(&scratch);
    assert_eq!(finalized_heights(&all), [1, 2, 3, 4, 5, 6]);
    // Each event names its own block, and follows the applied events of the block that made it
    // final: the genesis block's own, then the fourth block's for heights 2 and 3.
    for event in all
        .iter()
        .filter(|event| event.kind == Kind::BlockFinalized)
    {
        let block = &blocks[usize::try_from(event.height - 1).unwrap()];
        assert_eq!(
            (event.block_id, event.timestamp),
            (block.id, block.timestamp)
        );
        assert!(event.transaction.is_none());
    }
    let order: Vec<(Kind, u32)> = all.iter().map(|event| (event.kind, event.height)).collect();
    let at = |kind: Kind, height: u32| {
        order
            .iter()
            .position(|seen| *seen == (kind, height))
            .unwrap_or_else(|| panic!("{kind:?} {height}"))
    };
    assert!(at(Kind::BlockApplied, 1) < at(Kind::BlockFinalized, 1));
    assert!(at(Kind::BlockFinalized, 1) < at(Kind::BlockApplied, 2));
    let fourth = at(Kind::TransactionApplied, 4);
    assert!(fourth < at(Kind::BlockFinalized, 2));
    assert!(at(Kind::BlockFinalized, 2) < at(Kind::BlockFinalized, 3));
    assert!(at(Kind::BlockFinalized, 3) < at(Kind::BlockApplied, 5));
    // The data of the event: the network and the block, nothing else.
    let rendering = heartwood_indexer::sse::Rendering {
        network: "iceroot-devnet".into(),
        epoch_seconds: 0,
        hrp: heartwood_primitives::Hrp::Tice,
    };
    let event = all
        .iter()
        .find(|event| event.kind == Kind::BlockFinalized)
        .expect("an event");
    let data: serde_json::Value = serde_json::from_str(&event.data(&rendering)).unwrap();
    assert_eq!(
        data.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["network_identifier", "block_identifier"]
    );
    assert_eq!(Kind::BlockFinalized.name(), "block.finalized");
}

#[test]
fn a_switch_that_reverts_the_advancing_block_sends_no_second_event() {
    let scratch = Scratch::new("fin39-finalized-switch");
    std::fs::create_dir_all(&scratch.0).unwrap();
    let mut index = Index::open(&scratch.file()).unwrap();
    // Branch 0 advances the tally to 4 at height 6; branch 1, from the common block 5, reaches 4
    // only at height 7 and then 5.
    let ours = chain(6, 0, |height| if height < 6 { 2 } else { 4 });
    for block in &ours {
        index.apply(block, |_| Ok(())).unwrap();
    }
    assert_eq!(finalized_heights(&events(&scratch)), [1, 2, 3, 4]);
    assert_eq!(index.revert_to(5).unwrap(), 1);
    assert_eq!(count(&index, "finality_heights"), 5);
    let mut parent = ours[4].clone();
    for height in 6..=8 {
        let mut block = next(&parent, 1);
        block.finality = parts(
            match height {
                6 => 2,
                7 => 4,
                _ => 5,
            },
            None,
        );
        index.apply(&block, |_| Ok(())).unwrap();
        parent = block;
    }
    let all = events(&scratch);
    assert_eq!(finalized_heights(&all), [1, 2, 3, 4, 5], "no height twice");
    // The revert took the block back and no finalized event.
    assert_eq!(
        all.iter()
            .filter(|event| event.kind == Kind::BlockReverted)
            .count(),
        1
    );
}

#[test]
fn a_restart_that_replays_the_same_blocks_sends_no_second_event() {
    let scratch = Scratch::new("fin39-finalized-restart");
    std::fs::create_dir_all(&scratch.0).unwrap();
    let blocks = chain(8, 0, |height| height.saturating_sub(2).max(1));
    {
        let mut index = Index::open(&scratch.file()).unwrap();
        for block in &blocks[..7] {
            index.apply(block, |_| Ok(())).unwrap();
        }
    }
    assert_eq!(finalized_heights(&events(&scratch)), [1, 2, 3, 4, 5]);
    // The index file opened again, as after a restart, is given the blocks it holds once more:
    // each is kept as it is and names no height again.
    let mut index = Index::open(&scratch.file()).unwrap();
    for block in &blocks[..7] {
        index.apply_over(block, |_| Ok(())).unwrap();
    }
    assert_eq!(finalized_heights(&events(&scratch)), [1, 2, 3, 4, 5]);
    // Four blocks taken back and given again reach the same tally: nothing is named twice.
    assert_eq!(index.revert_to(3).unwrap(), 4);
    for block in &blocks[3..7] {
        index.apply(block, |_| Ok(())).unwrap();
    }
    assert_eq!(finalized_heights(&events(&scratch)), [1, 2, 3, 4, 5]);
    // The file opened once more after the revert: the next advance names only the new height.
    drop(index);
    let mut index = Index::open(&scratch.file()).unwrap();
    index.apply(&blocks[7], |_| Ok(())).unwrap();
    assert_eq!(
        finalized_heights(&events(&scratch)),
        [1, 2, 3, 4, 5, 6],
        "no height twice"
    );
    assert_eq!(count(&index, "finality_heights"), 8);
}

#[test]
fn the_rows_of_the_opened_rounds_and_the_finalized_heights_are_saved_and_taken_back() {
    let scratch = Scratch::new("fin39-finality-rows");
    std::fs::create_dir_all(&scratch.0).unwrap();
    let mut index = Index::open(&scratch.file()).unwrap();
    let blocks = chain(7, 0, |height| height.saturating_sub(2).max(1));
    for block in &blocks {
        index.apply(block, |_| Ok(())).unwrap();
    }
    // Rounds opened at heights 1, 3 and 6, two seats each.
    assert_eq!(count(&index, "finality_heights"), 7);
    assert_eq!(count(&index, "finality_rounds"), 3);
    assert_eq!(count(&index, "finality_seats"), 6);
    assert_eq!(count(&index, "penalties"), 0);
    let connection = rusqlite::Connection::open(scratch.file()).unwrap();
    let rows: Vec<RoundRowRead> = connection
        .prepare(
            "SELECT height, round, sequence, checked, election_height, entering FROM finality_rounds
             ORDER BY round",
        )
        .unwrap()
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
            ))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        rows,
        [
            (1, 1, 0, 0, None, None),
            (3, 2, 1, 1, Some(3), Some(vec![0x43; 32])),
            (6, 3, 1, 1, Some(6), Some(vec![0x43; 32])),
        ]
    );
    let seats: Vec<(i64, i64, Vec<u8>, i64)> = connection
        .prepare("SELECT round, seat, validator, ranking_rank FROM finality_seats WHERE round = 2")
        .unwrap()
        .query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(
        seats,
        [(2, 1, vec![0x41; 32], 1), (2, 2, vec![0x42; 32], 3)]
    );
    drop(connection);
    // A revert to height 4 takes the rows of the later blocks back.
    assert_eq!(index.revert_to(4).unwrap(), 3);
    assert_eq!(count(&index, "finality_heights"), 4);
    assert_eq!(count(&index, "finality_rounds"), 2);
    assert_eq!(count(&index, "finality_seats"), 4);
}

#[test]
fn the_penalty_rows_of_a_block_are_saved_in_block_order_and_taken_back() {
    let scratch = Scratch::new("fin39-finality-penalties");
    std::fs::create_dir_all(&scratch.0).unwrap();
    let mut index = Index::open(&scratch.file()).unwrap();
    let mut blocks = chain(5, 0, |height| height.saturating_sub(2).max(1));
    let row = |position: u32, validator: u8| PenaltyRow {
        position,
        validator: [validator; 32],
        tx_id: [validator.wrapping_add(0x10); 32],
        kind: "DoubleForge",
        jail_start_round: 2,
        jail_end_round: 5,
        withheld_until_round: 6,
    };
    if let Some(parts) = blocks[3].finality.as_mut() {
        parts.penalties = vec![row(0, 0x41), row(2, 0x42)];
    }
    for block in &blocks {
        index.apply(block, |_| Ok(())).unwrap();
    }
    assert_eq!(count(&index, "penalties"), 2);
    let connection = rusqlite::Connection::open(scratch.file()).unwrap();
    let rows: Vec<PenaltyRead> = connection
        .prepare(
            "SELECT height, position, validator, tx_id, kind, jail_start_round, jail_end_round,
                withheld_until_round FROM penalties ORDER BY height, position",
        )
        .unwrap()
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                (row.get(5)?, row.get(6)?, row.get(7)?),
            ))
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let read = |position: i64, validator: u8| {
        (
            4,
            position,
            vec![validator; 32],
            vec![validator.wrapping_add(0x10); 32],
            "DoubleForge".to_owned(),
            (2, 5, 6),
        )
    };
    assert_eq!(rows, [read(0, 0x41), read(2, 0x42)]);
    drop(connection);
    // A revert below the block takes its rows back.
    index.revert_to(3).unwrap();
    assert_eq!(count(&index, "penalties"), 0);
}

/// A row of `penalties` as read back: height, position, validator, transaction id, kind and the
/// three rounds.
type PenaltyRead = (i64, i64, Vec<u8>, Vec<u8>, String, (i64, i64, i64));

#[test]
fn a_record_without_finality_parts_leaves_the_tables_empty_and_sends_no_finalized_event() {
    let scratch = Scratch::new("fin39-finality-none");
    std::fs::create_dir_all(&scratch.0).unwrap();
    let mut index = Index::open(&scratch.file()).unwrap();
    let mut block = genesis();
    index.apply(&block, |_| Ok(())).unwrap();
    for _ in 0..3 {
        block = next(&block, 0);
        index.apply(&block, |_| Ok(())).unwrap();
    }
    for table in [
        "finality_heights",
        "finality_rounds",
        "finality_seats",
        "penalties",
    ] {
        assert_eq!(count(&index, table), 0, "{table}");
    }
    assert!(finalized_heights(&events(&scratch)).is_empty());
}
