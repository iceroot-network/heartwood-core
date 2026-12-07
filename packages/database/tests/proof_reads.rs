//! The reads the builder of finality proofs makes: block rows without their transactions, the
//! transactions of some types over a range of heights, and a sender's transactions of some types
//! with its first one. Synthetic rows: block `h` holds `h % 3` transactions of one sender, the
//! transaction at place `s` of type `1/s`.

mod common;

use common::{Scratch, b32, fill};
use heartwood_database::ChainRead;

#[test]
fn block_rows_are_the_rows_of_the_blocks_without_their_transactions() {
    let scratch = Scratch::new("proof-reads-rows");
    let mut database = scratch.open();
    fill(&mut database, 9);
    let rows = database.block_rows(2, 5, 10).unwrap();
    let heights: Vec<u32> = rows.iter().map(|row| row.height).collect();
    assert_eq!(heights, [2, 3, 4, 5]);
    for row in &rows {
        assert_eq!(*row, database.block_at(row.height).unwrap().unwrap().block);
    }
    assert_eq!(database.block_rows(8, 20, 1).unwrap().len(), 1, "the limit");
    assert!(database.block_rows(10, 20, 5).unwrap().is_empty());
}

#[test]
fn transactions_of_types_are_read_by_range_and_type_in_chain_order() {
    let scratch = Scratch::new("proof-reads-types");
    let mut database = scratch.open();
    fill(&mut database, 9);
    let at = |rows: Vec<heartwood_database::TransactionRow>| -> Vec<(u32, u32)> {
        rows.iter().map(|r| (r.block_height, r.sequence)).collect()
    };
    assert_eq!(
        at(database
            .transactions_of_types(1, 9, &[(1, 1)], 100)
            .unwrap()),
        [(2, 1), (5, 1), (8, 1)]
    );
    assert_eq!(
        at(database
            .transactions_of_types(3, 8, &[(1, 0), (1, 1)], 100)
            .unwrap()),
        [(4, 0), (5, 0), (5, 1), (7, 0), (8, 0), (8, 1)]
    );
    assert!(
        database
            .transactions_of_types(1, 9, &[(2, 1)], 100)
            .unwrap()
            .is_empty()
    );
    assert!(
        database
            .transactions_of_types(1, 9, &[], 100)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn a_senders_transactions_of_types_come_with_its_first() {
    let scratch = Scratch::new("proof-reads-sender");
    let mut database = scratch.open();
    fill(&mut database, 9);
    let at = |rows: Vec<heartwood_database::TransactionRow>| -> Vec<(u32, u32)> {
        rows.iter().map(|r| (r.block_height, r.sequence)).collect()
    };
    let sender = b32(0x51);
    assert_eq!(
        at(database
            .sender_transactions(&sender, &[(1, 1)], 100)
            .unwrap()),
        [(1, 0), (2, 1), (5, 1), (8, 1)]
    );
    assert_eq!(
        at(database.sender_transactions(&sender, &[], 100).unwrap()),
        [(1, 0)],
        "the first alone"
    );
    assert!(
        database
            .sender_transactions(&b32(0x52), &[(1, 1)], 100)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn the_reads_of_transactions_stop_at_their_limit_and_keep_chain_order() {
    let scratch = Scratch::new("proof-reads-limits");
    let mut database = scratch.open();
    fill(&mut database, 9);
    let at = |rows: Vec<heartwood_database::TransactionRow>| -> Vec<(u32, u32)> {
        rows.iter().map(|r| (r.block_height, r.sequence)).collect()
    };
    // The first rows in chain order, whatever the range holds.
    assert_eq!(
        at(database
            .transactions_of_types(1, 9, &[(1, 0), (1, 1)], 3)
            .unwrap()),
        [(1, 0), (2, 0), (2, 1)]
    );
    assert!(
        database
            .transactions_of_types(1, 9, &[(1, 1)], 0)
            .unwrap()
            .is_empty()
    );
    // The sender's rows with its first, cut at the limit.
    let sender = b32(0x51);
    assert_eq!(
        at(database.sender_transactions(&sender, &[(1, 1)], 2).unwrap()),
        [(1, 0), (2, 1)]
    );
    // The ids of the transactions of a range of blocks, cut at the limit.
    let all = database.forged_transaction_ids(1, 9, 1_000).unwrap();
    assert_eq!(all.len(), 9);
    assert_eq!(database.forged_transaction_ids(1, 9, 4).unwrap(), all[..4]);
    assert_eq!(database.forged_transaction_ids(4, 5, 100).unwrap().len(), 3);
}

#[test]
fn the_type_list_is_a_parameter_not_a_part_of_the_statement() {
    let scratch = Scratch::new("proof-reads-types-param");
    let mut database = scratch.open();
    fill(&mut database, 9);
    // More distinct lists than the connection's statement cache holds, and values at the ends of
    // their ranges: each answers on its own and none disturbs the next.
    for extra in 0..200_u32 {
        let found = database
            .transactions_of_types(1, 9, &[(1, 1), (u32::MAX, u16::MAX), (extra + 10, 0)], 100)
            .unwrap();
        assert_eq!(found.len(), 3, "list {extra}");
    }
    assert_eq!(
        database
            .transactions_of_types(1, 9, &[(1, 1)], 100)
            .unwrap()
            .len(),
        3
    );
}
