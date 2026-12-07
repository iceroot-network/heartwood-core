//! Rows go in and come back as they were: blocks with their transactions, amounts at the ends of
//! the `u128` range, the lookups by height, id and range, and the refusals of rows that contradict
//! each other. Synthetic rows only.

mod common;

use common::{Scratch, b32, block, block_id, fill, heights};
use heartwood_database::{ChainRead, ChainWrite, DatabaseError, ProducerRow};

#[test]
fn a_block_with_its_transactions_reads_back_by_height_id_and_range() {
    let scratch = Scratch::new("rows-block");
    let mut database = scratch.open();
    fill(&mut database, 6);
    for height in 1..=6 {
        let want = block(height, height % 3);
        assert_eq!(database.block_at(height).unwrap(), Some(want.clone()));
        assert_eq!(database.block_by_id(&block_id(height)).unwrap(), Some(want));
        assert_eq!(
            database.block_id_at(height).unwrap(),
            Some(block_id(height))
        );
    }
    assert_eq!(database.block_at(7).unwrap(), None);
    assert_eq!(database.block_by_id(&b32(1)).unwrap(), None);
    assert_eq!(database.tip_height().unwrap(), Some(6));
    assert_eq!(database.last_block().unwrap(), Some(block(6, 0)));
    let range = database.blocks(2, 4, 100).unwrap();
    assert_eq!(range, vec![block(2, 2), block(3, 0), block(4, 1)]);
    assert_eq!(heights(&database), [1, 2, 3, 4, 5, 6]);
    assert!(database.blocks(9, 12, 100).unwrap().is_empty());
    // The limit keeps the lowest heights.
    let capped = database.blocks(2, 6, 2).unwrap();
    assert_eq!(capped, vec![block(2, 2), block(3, 0)]);
    assert!(database.blocks(2, 6, 0).unwrap().is_empty());
}

#[test]
fn the_producer_read_answers_the_block_row_s_id_and_producer_committed_and_in_an_open_chunk() {
    let scratch = Scratch::new("rows-producer");
    let mut database = scratch.open();
    // Each height names its own producer, so a read of a fixed row, of another column or of
    // another height does not pass.
    let made = |height: u32| {
        let mut stored = block(height, height % 3);
        stored.block.producer = b32(0x40 + u8::try_from(height).expect("small"));
        stored
    };
    let mut chunk = database.begin().unwrap();
    for height in 1..=4 {
        chunk.put_block(&made(height)).unwrap();
    }
    chunk.commit().unwrap();
    let mut chunk = database.begin().unwrap();
    for height in 5..=7 {
        chunk.put_block(&made(height)).unwrap();
    }
    // The open chunk answers its own rows and the committed ones; the store only the committed.
    for height in 1..=7 {
        let stored = chunk.block_at(height).unwrap().expect("a block");
        let want = ProducerRow {
            id: stored.block.id,
            producer: stored.block.producer,
        };
        assert_eq!(want.producer, b32(0x40 + u8::try_from(height).unwrap()));
        assert_eq!(
            chunk.producer_at(height).unwrap(),
            Some(want),
            "height {height}"
        );
    }
    assert_eq!(chunk.producer_at(8).unwrap(), None);
    assert_eq!(chunk.producer_at(0).unwrap(), None);
    assert_eq!(chunk.producer_at(u32::MAX).unwrap(), None);
    drop(chunk);
    for height in 1..=4 {
        let stored = database.block_at(height).unwrap().expect("a block");
        assert_eq!(
            database.producer_at(height).unwrap(),
            Some(ProducerRow {
                id: stored.block.id,
                producer: stored.block.producer,
            })
        );
    }
    assert_eq!(database.producer_at(5).unwrap(), None, "a dropped chunk");
}

#[test]
fn an_empty_store_reads_as_empty() {
    let scratch = Scratch::new("rows-empty");
    let database = scratch.open();
    assert_eq!(database.last_block().unwrap(), None);
    assert_eq!(database.tip_height().unwrap(), None);
    assert!(database.state_records().unwrap().chain.is_empty());
    assert_eq!(database.undo_window().unwrap(), None);
    assert_eq!(database.meta().unwrap(), None);
    assert!(database.missed_blocks(0, 1_000).unwrap().is_empty());
    assert!(database.integrity().unwrap().is_ok());
}

#[test]
fn transactions_read_back_in_block_order_with_their_figures() {
    let scratch = Scratch::new("rows-transactions");
    let mut database = scratch.open();
    fill(&mut database, 5);
    let ids = database.forged_transaction_ids(2, u32::MAX, 1_000).unwrap();
    let want: Vec<[u8; 32]> = (2..=5)
        .flat_map(|height| {
            block(height, height % 3)
                .transactions
                .into_iter()
                .map(|row| row.id)
        })
        .collect();
    assert_eq!(ids, want);
    let row = &block(5, 2).transactions[1];
    assert_eq!(database.transaction(&row.id).unwrap().as_ref(), Some(row));
    assert_eq!(database.transaction(&b32(9)).unwrap(), None);
}

#[test]
fn amounts_keep_every_value_of_the_u128_range_and_their_byte_order() {
    let scratch = Scratch::new("rows-amounts");
    let mut database = scratch.open();
    let mut stored = block(1, 5);
    let extremes = [
        0u128,
        1,
        u128::from(u64::MAX),
        u128::from(u64::MAX) + 1,
        u128::MAX,
    ];
    stored.block.total_fee = u128::MAX;
    stored.block.reward = u128::from(u64::MAX) + 1;
    for (row, fee) in stored.transactions.iter_mut().zip(extremes) {
        row.fee = fee;
    }
    let mut chunk = database.begin().unwrap();
    chunk.put_block(&stored).unwrap();
    chunk.commit().unwrap();
    assert_eq!(database.block_at(1).unwrap(), Some(stored));
    // The column is ordered by its bytes, and byte order is numeric order.
    let reader = rusqlite::Connection::open_with_flags(
        scratch.settings().path,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let mut statement = reader
        .prepare("SELECT fee FROM transactions ORDER BY fee")
        .unwrap();
    let stored_order: Vec<u128> = statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(|bytes| u128::from_be_bytes(bytes.unwrap().try_into().unwrap()))
        .collect();
    assert_eq!(stored_order, extremes);
}

#[test]
fn a_block_whose_rows_contradict_each_other_is_not_stored() {
    let scratch = Scratch::new("rows-contradiction");
    let mut database = scratch.open();
    let invalid = |result: Result<(), DatabaseError>| {
        assert!(
            matches!(result, Err(DatabaseError::InvalidRow { .. })),
            "{result:?}"
        );
    };
    let mut chunk = database.begin().unwrap();
    // A count that is not the rows carried.
    let mut wrong_count = block(1, 2);
    wrong_count.block.number_of_transactions = 3;
    invalid(chunk.put_block(&wrong_count));
    // A row at the wrong position or under the wrong block.
    let mut wrong_position = block(1, 2);
    wrong_position.transactions[1].sequence = 5;
    invalid(chunk.put_block(&wrong_position));
    let mut wrong_block = block(1, 2);
    wrong_block.transactions[0].block_height = 2;
    invalid(chunk.put_block(&wrong_block));
    // The chain starts at height 1.
    invalid(chunk.put_block(&block(2, 0)));
    chunk.put_block(&block(1, 0)).unwrap();
    // It has no gap and no other parent.
    invalid(chunk.put_block(&block(3, 0)));
    let mut other_parent = block(2, 0);
    other_parent.block.previous_block = b32(0x99);
    invalid(chunk.put_block(&other_parent));
    invalid(chunk.put_block(&block(1, 0)));
    chunk.put_block(&block(2, 0)).unwrap();
    chunk.commit().unwrap();
    assert_eq!(heights(&database), [1, 2]);
}

#[test]
fn deleting_blocks_above_a_height_takes_their_transactions_and_undo_records_along() {
    let scratch = Scratch::new("rows-delete");
    let mut database = scratch.open();
    fill(&mut database, 8);
    let mut chunk = database.begin().unwrap();
    for height in 2..=8 {
        chunk
            .put_undo(&heartwood_database::UndoRow {
                height,
                record: vec![height.to_le_bytes()[0]],
            })
            .unwrap();
    }
    chunk.commit().unwrap();
    assert_eq!(database.undo_window().unwrap(), Some((2, 8)));
    let mut chunk = database.begin().unwrap();
    chunk.delete_blocks_above(5).unwrap();
    chunk.commit().unwrap();
    assert_eq!(heights(&database), [1, 2, 3, 4, 5]);
    assert_eq!(database.undo_window().unwrap(), Some((2, 5)));
    assert_eq!(
        database.forged_transaction_ids(6, u32::MAX, 1_000).unwrap(),
        Vec::<[u8; 32]>::new()
    );
    assert_eq!(
        database
            .transaction(&block(6, 0).transactions.first().map_or(b32(0), |t| t.id))
            .unwrap(),
        None
    );
    // The next block continues from the new tip.
    let mut chunk = database.begin().unwrap();
    chunk.put_block(&block(6, 1)).unwrap();
    chunk.commit().unwrap();
    assert_eq!(database.tip_height().unwrap(), Some(6));
    // The genesis block stays.
    let mut chunk = database.begin().unwrap();
    assert!(matches!(
        chunk.delete_blocks_above(0),
        Err(DatabaseError::InvalidRow { .. })
    ));
}

#[test]
fn the_undo_store_keeps_a_record_per_block_and_prunes_from_below() {
    let scratch = Scratch::new("rows-undo");
    let mut database = scratch.open();
    fill(&mut database, 10);
    let mut chunk = database.begin().unwrap();
    // There is no record for a block that is not stored.
    assert!(matches!(
        chunk.put_undo(&heartwood_database::UndoRow {
            height: 11,
            record: vec![1]
        }),
        Err(DatabaseError::InvalidRow { .. })
    ));
    for height in 2..=10 {
        chunk
            .put_undo(&heartwood_database::UndoRow {
                height,
                record: vec![9; usize::try_from(height).unwrap()],
            })
            .unwrap();
    }
    // A second write for a height replaces the first.
    chunk
        .put_undo(&heartwood_database::UndoRow {
            height: 10,
            record: vec![1, 2, 3],
        })
        .unwrap();
    chunk.commit().unwrap();
    assert_eq!(database.undo(10).unwrap().unwrap().record, vec![1, 2, 3]);
    assert_eq!(database.undo(4).unwrap().unwrap().record, vec![9; 4]);
    assert_eq!(database.undo(1).unwrap(), None);
    let mut chunk = database.begin().unwrap();
    assert_eq!(chunk.delete_undo_below(7).unwrap(), 5);
    assert_eq!(chunk.delete_undo_below(7).unwrap(), 0);
    chunk.commit().unwrap();
    assert_eq!(database.undo_window().unwrap(), Some((7, 10)));
    assert_eq!(database.undo(6).unwrap(), None);
}

#[test]
fn the_rows_of_one_type_from_one_sender_are_read_in_chain_order() {
    let scratch = Scratch::new("rows-sender-type");
    let mut database = scratch.open();
    // Plain stored rows: in each block the rows of sequence 1 and 3 name the sender of 32 zero
    // bytes; their types are those of the helper (the sequence modulo 4, in group 1).
    let made = |height: u32| {
        let mut stored = block(height, 4);
        for row in &mut stored.transactions {
            if row.sequence % 2 == 1 {
                row.sender = [0; 32];
            }
        }
        stored
    };
    let mut chunk = database.begin().unwrap();
    for height in 1..=3 {
        chunk.put_block(&made(height)).unwrap();
    }
    chunk.commit().unwrap();
    let found = database
        .transactions_by_sender_type(&[0; 32], 1, 3, None, u32::MAX)
        .unwrap();
    let places: Vec<(u32, u32)> = found
        .iter()
        .map(|row| (row.block_height, row.sequence))
        .collect();
    assert_eq!(places, [(1, 3), (2, 3), (3, 3)]);
    assert_eq!(found[1], made(2).transactions[3]);
    // Another type, another group or another sender finds nothing of those.
    assert!(
        database
            .transactions_by_sender_type(&[0; 32], 1, 2, None, u32::MAX)
            .unwrap()
            .is_empty()
    );
    assert!(
        database
            .transactions_by_sender_type(&[0; 32], 0, 3, None, u32::MAX)
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        database
            .transactions_by_sender_type(&b32(0x51), 1, 2, None, u32::MAX)
            .unwrap()
            .len(),
        3
    );
    assert!(
        database
            .transactions_by_sender_type(&b32(0x52), 1, 2, None, u32::MAX)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn the_rows_of_one_type_from_one_sender_are_paged_by_the_place_of_the_last_row() {
    let scratch = Scratch::new("rows-sender-type-paged");
    let mut database = scratch.open();
    let made = |height: u32| {
        let mut stored = block(height, 4);
        for row in &mut stored.transactions {
            row.sender = [0; 32];
            row.type_id = 3;
        }
        stored
    };
    let mut chunk = database.begin().unwrap();
    for height in 1..=3 {
        chunk.put_block(&made(height)).unwrap();
    }
    chunk.commit().unwrap();
    let place = |rows: &[heartwood_database::TransactionRow]| -> Vec<(u32, u32)> {
        rows.iter()
            .map(|row| (row.block_height, row.sequence))
            .collect()
    };
    let page = |after: Option<(u32, u32)>, limit: u32| {
        let rows = database.transactions_by_sender_type(&[0; 32], 1, 3, after, limit);
        place(&rows.unwrap())
    };
    // Twelve rows in all (four to a block): pages of five, then the rest.
    let first = page(None, 5);
    assert_eq!(first, [(1, 0), (1, 1), (1, 2), (1, 3), (2, 0)]);
    let second = page(first.last().copied(), 5);
    assert_eq!(second, [(2, 1), (2, 2), (2, 3), (3, 0), (3, 1)]);
    let third = page(second.last().copied(), 5);
    assert_eq!(third, [(3, 2), (3, 3)]);
    assert!(page(third.last().copied(), 5).is_empty());
    // The pages together are the whole list, and a limit of zero reads nothing.
    let all = page(None, u32::MAX);
    assert_eq!(all.len(), 12);
    assert_eq!([first, second, third].concat(), all);
    assert!(page(None, 0).is_empty());
    // A place that no row holds still divides the list: the rows after it.
    assert_eq!(page(Some((2, 9)), 2), [(3, 0), (3, 1)]);
    assert_eq!(page(Some((0, 0)), 1), [(1, 0)]);
}
